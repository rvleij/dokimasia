"""Comprehensive trilingual (EN / NL / DE) localization tests for portal pages and research results."""
from __future__ import annotations

from datetime import datetime, timezone
import unittest

from dokimasia import (
    classify,
    decision_explanation,
    decision_notices,
    decision_pages,
    i18n,
    investigator,
    portal_pages,
)
from dokimasia.i18n import de, en, nl
from dokimasia.i18n.localize import localize_research_text, localize_signal_text

# Dutch phrases that must NEVER leak into English or German rendered portal pages.
DUTCH_LEAK_MARKERS = (
    "Fase 1 — Waarom viel deze mail op?",
    "Automatische behandeling",
    "Gewone waarschuwing",
    "Vlag bevestigd",
    "displaynaam komt overeen met bekend contact",
    "displaynaam-impersonatie van contact",
    "Fase 2 — AI-onderzoek",
    "Lokale tweede beoordeling",
    "Onderzoeksoordeel:",
    "Dossiertoets van opgeslagen bewijs",
    "Bevindingen",
    "Onzekerheid:",
    "Menselijk oordeel:",
    "Relatiecontext — stand van nu",
    "Steekproef van IMAP-kopieën",
    "Geen positief bewijs dat de waarschuwing verklaart.",
    "Hard signaal blijft staan:",
    "Niet automatisch verlaagd",
    "jij beslist",
    "Na 14 dagen niet meer in Loopt nog",
    "Geen onderzoeken voor deze selectie.",
    "Oorspronkelijke reden",
    "Onderzoeksresultaat",
    "Baselinetelling (context):",
    "Gestempelde DMARC: fail",
    "Betaalwaarschuwing",
    "Verlaagd · geen kaart",
)


def _sample_decision_dict() -> dict:
    """Build a realistic decision detail dict matching the exact production portal structure."""
    now = datetime(2026, 12, 9, 9, 0, tzinfo=timezone.utc)
    return {
        "id": 230,
        "kind": "mail",
        "status": "open",
        "source_version": 1,
        "mailbox": "alice@example.com",
        "sender": "notifications@github.com",
        "subject": "Re: [org/repo] Release checklist",
        "expired": False,
        "source_current": True,
        "deadline": now,
        "model_verdict": "safe",
        "category": "notification",
        "model_reasons": "",
        "profile_source": {
            "action_status": "succeeded",
            "action_reason": "flagged_verified",
            "action_proof": {},
            "reason": "ordinary",
            "dossier": {
                "profile_relation": {
                    "version": "profile_relation_v1",
                    "status": "actueel",
                    "in_n": 4,
                    "out_n": 2,
                    "as_of": "2026-12-09T08:00:00+00:00",
                    "last_seen": "2026-12-08T12:00:00+00:00",
                }
            },
        },
        "evidence": {
            "version": 1,
            "floor": "suspicious",
            "hard": True,
            "bill_warning": "IBAN gewijzigd — Example Vendor nu NL91ABNA0417164300.",
            "raises": [
                {
                    "before": "safe",
                    "floor": "suspicious",
                    "reasons": [
                        "displaynaam komt overeen met bekend contact op example.org, maar mail komt van github.com"
                    ],
                    "hits": [
                        "displaynaam komt overeen met bekend contact op example.org, maar mail komt van github.com"
                    ],
                }
            ],
            "hits": [
                "displaynaam komt overeen met bekend contact op example.org, maar mail komt van github.com",
                "bekend: 4 in / 2 uit, antwoordt 50% van de tijd",
                "bekend sinds 2026-01 (organisatie)",
                "risicobijlage invoice.html",
            ],
            "display_risk": {
                "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                "spam_score": -0.5,
                "asks_for": {
                    "personal_data": False,
                    "payment": False,
                    "credentials": False,
                    "attachment_open": False,
                },
                "has_attachments": False,
            },
        },
        "review_source": {
            "hard_hits": ["displaynaam-impersonatie van contact op example.org"],
            "covered_hard_hits": [],
            "stamp_dmarc": "fail",
            "local_complete": True,
            "local_verdict": "verdacht",
            "local_summary": (
                "Hard signaal blijft staan: displaynaam-impersonatie van contact op example.org"
            ),
        },
        "report": {
            "summary": "Verdacht",
            "findings": [
                "Aanleiding: handmatig aangevraagd",
                "Vastgelegd signaal: displaynaam komt overeen met bekend contact op example.org, maar mail komt van github.com",
                "Lokale toets van opgeslagen besluitbewijs en relatiehistorie. "
                "Geen externe verificatie of hercontrole van bijlagen. "
                "Controleer order, betaling of zending via een bekend kanaal.",
            ],
        },
        "relation_context_v2": {
            "shape_seen": {
                "status": "onvoldoende_steekproef",
                "as_of": "2026-12-09T08:00:00+00:00",
                "window_start": "2026-09-09T08:00:00+00:00",
                "reason": "geen_actuele_contactafleiding",
                "sample": {"gelabeld": 2, "open": 0},
            },
            "reply_latency_h": {
                "status": "actueel",
                "as_of": "2026-12-09T08:00:00+00:00",
                "value": {"uren": 3.5, "paren": 6},
                "sample": {"volgroeid": 10, "gekoppeld": 6, "basis": 10},
            },
        },
    }


class PortalTrilingualLocalizationTests(unittest.TestCase):
    def test_catalog_key_parity_across_en_nl_de(self):
        self.assertEqual(set(en.STRINGS), set(nl.STRINGS))
        self.assertEqual(set(en.STRINGS), set(de.STRINGS))
        for key, value in en.STRINGS.items():
            if isinstance(value, dict):
                self.assertEqual(set(value), set(nl.STRINGS[key]), f"NL nested mismatch on {key}")
                self.assertEqual(set(value), set(de.STRINGS[key]), f"DE nested mismatch on {key}")

    def test_decision_detail_page_has_zero_dutch_leaks_in_en_and_de(self):
        d = _sample_decision_dict()
        with i18n.use_language("en"):
            html_en = decision_pages.detail(d, may_answer=False)
        for leak in DUTCH_LEAK_MARKERS:
            self.assertNotIn(leak, html_en, f"Dutch leak in EN page: {leak!r}")
        self.assertIn("Full investigation &amp; audit details", html_en)
        self.assertIn("Flagged in mailbox", html_en)
        self.assertIn("Automatic handling", html_en)
        self.assertIn("Standard warning.", html_en)
        self.assertIn("Flag confirmed.", html_en)
        self.assertIn("display name matches a known contact at example.org, but email comes from github.com", html_en)
        self.assertIn("display-name impersonation of a contact at example.org", html_en)
        self.assertIn("Baseline count (context): 4 received / 2 outbound (including drafts)", html_en)
        self.assertIn("AI Investigator reasoning &amp; evidence", html_en)
        self.assertIn("Hard signal remains in place: display-name impersonation of a contact at example.org", html_en)
        self.assertIn("Dossier review of recorded evidence", html_en)
        self.assertIn("Findings", html_en)
        self.assertIn("Trigger: manually requested", html_en)
        self.assertIn("Relationship baseline (90-day IMAP scan)", html_en)
        self.assertIn("3.5 hours (6 pairs)", html_en)
        self.assertNotIn("&lt;time", html_en)

        with i18n.use_language("de"):
            html_de = decision_pages.detail(d, may_answer=False)
        for leak in DUTCH_LEAK_MARKERS:
            self.assertNotIn(leak, html_de, f"Dutch leak in DE page: {leak!r}")
        self.assertIn("Vollständige Untersuchung &amp; Prüfdetails", html_de)
        self.assertIn("Im Postfach markiert", html_de)
        self.assertIn("Automatische Behandlung", html_de)
        self.assertIn("Standardwarnung.", html_de)
        self.assertIn("Markierung bestätigt.", html_de)
        self.assertIn("Anzeigename stimmt mit bekanntem Kontakt auf example.org überein, aber E-Mail kommt von github.com", html_de)
        self.assertIn("Anzeigenamen-Imitation eines Kontakts auf example.org", html_de)
        self.assertIn("Basiszählung (Kontext): 4 empfangen / 2 gesendet (inkl. Entwürfe)", html_de)
        self.assertIn("KI-Investigator: Begründung &amp; Belege", html_de)
        self.assertIn("Hartes Signal bleibt bestehen: Anzeigenamen-Imitation eines Kontakts auf example.org", html_de)
        self.assertIn("Dossierprüfung gespeicherter Belege", html_de)
        self.assertIn("Befunde", html_de)
        self.assertIn("Auslöser: manuell angefordert", html_de)
        self.assertIn("Kontaktbasis (90-Tage-IMAP-Scan)", html_de)
        self.assertIn("3.5 Stunden (6 Paare)", html_de)
        self.assertIn("<summary>Kontext</summary>", html_de)
        self.assertNotIn("&lt;time", html_de)

        with i18n.use_language("nl"):
            html_nl = decision_pages.detail(d, may_answer=False)
        self.assertIn("Volledig onderzoek &amp; technische details", html_nl)
        self.assertIn("Gemarkeerd in mailbox", html_nl)
        self.assertIn("Automatische behandeling", html_nl)
        self.assertIn("AI Investigator: redenering &amp; bewijs", html_nl)
        self.assertIn("Relatiebasis (90-dagen IMAP-scan)", html_nl)
        self.assertNotIn("&lt;time", html_nl)

    def test_investigations_page_localized_in_en_nl_de(self):
        rows = [
            {
                "decision_id": None,
                "subject": "Quarterly report",
                "mailbox": "alice@example.com",
                "age": 1800,
                "raises": [
                    {
                        "before": "safe",
                        "floor": "review",
                        "reasons": ["wegwerp-e-maildomein (mailinator.com)"],
                    }
                ],
                "initial_reasons": [],
                "outcome": "verlaagd",
                "choice": "flag_unneeded",
                "verdict": "legitiem",
                "summary": "Geen positief bewijs dat de waarschuwing verklaart. DNS voor example.net: adres gevonden. Dit bewijst geen eigendom of veiligheid.",
            }
        ]
        with i18n.use_language("en"):
            page_en = decision_pages.investigations(rows, ["nieuwe_vorm"], ["alice"], "", "", "", 0)
        self.assertIn("<h1>Investigations</h1>", page_en)
        self.assertIn("Original reason", page_en)
        self.assertIn("disposable email domain (mailinator.com)", page_en)
        self.assertIn("No positive evidence explaining away the warning.", page_en)
        self.assertIn("DNS for example.net: address found.", page_en)
        self.assertIn("Lowered · no card", page_en)
        self.assertIn("False warning", page_en)
        for leak in DUTCH_LEAK_MARKERS:
            self.assertNotIn(leak, page_en)

        with i18n.use_language("de"):
            page_de = decision_pages.investigations(rows, ["nieuwe_vorm"], ["alice"], "", "", "", 0)
        self.assertIn("<h1>Untersuchungen</h1>", page_de)
        self.assertIn("Ursprünglicher Grund", page_de)
        self.assertIn("Wegwerf-E-Mail-Domain (mailinator.com)", page_de)
        self.assertIn("Kein positiver Nachweis, der die Warnung entkräftet.", page_de)
        self.assertIn("Herabgestuft · keine Karte", page_de)
        self.assertIn("Fehlwarnung", page_de)
        for leak in DUTCH_LEAK_MARKERS:
            self.assertNotIn(leak, page_de)

    def test_research_summary_and_second_opinion_localization(self):
        raw = (
            "AI second-opinion (92% legitiem): Looks like a normal billing reminder. "
            "Niet automatisch verlaagd (ongeankerd IBAN aanwezig); jij beslist."
        )
        en_txt = localize_research_text(raw, "en")
        de_txt = localize_research_text(raw, "de")
        nl_txt = localize_research_text(raw, "nl")
        self.assertIn("AI second opinion (92% legitimate):", en_txt)
        self.assertIn("Not automatically lowered (unanchored IBAN present); your decision.", en_txt)
        self.assertIn("KI-Zweitbewertung (92% legitim):", de_txt)
        self.assertIn("Nicht automatisch herabgestuft (nicht verankerte IBAN vorhanden); Sie entscheiden.", de_txt)
        self.assertEqual(nl_txt, raw)

        hard_dns = (
            "Hard signaal blijft staan: linktekst example.org -> evil.example.net "
            "DNS voor example.net: geen bruikbaar antwoord. Dit bewijst geen eigendom of veiligheid."
        )
        self.assertEqual(
            localize_research_text(hard_dns, "en"),
            "Hard signal remains in place: link text example.org -> evil.example.net "
            "DNS for example.net: no usable answer. This does not prove ownership or safety.",
        )
        self.assertEqual(
            localize_research_text(hard_dns, "de"),
            "Hartes Signal bleibt bestehen: Linktext example.org -> evil.example.net "
            "DNS für example.net: keine brauchbare Antwort. Dies beweist weder Eigentümerschaft noch Sicherheit.",
        )

    def test_signal_localization_covers_core_rule_templates(self):
        samples = [
            "dmarc=fail (rspamd liet het door)",
            "merk-domein faalt eigen DMARC",
            "vrije mail (gmail.com) in de displaynaam van een merk",
            "lijken-op-domein paypa1.com ~ paypal.com",
            "linktekst paypal.com wijst naar evil.example",
            "IBAN-afwijking: onbekend IBAN tegenover geverifieerd betaalanker; rekeninghouder niet bewezen",
            "QR-code met externe link in bijlage/afbeelding: phish.example",
            "vermoedelijke prompt-injectie in mailinhoud (instructie-override of delimiter-smokkel)",
            "nieuw gedeeld SaaS-/bestandsplatform in link: forms.gle",
            "te weinig data: categorie onbekend of model onvoldoende zeker",
        ]
        for s in samples:
            self.assertEqual(localize_signal_text(s, "nl"), s)
            self.assertNotEqual(localize_signal_text(s, "en"), s, f"EN untranslated: {s}")
            self.assertNotEqual(localize_signal_text(s, "de"), s, f"DE untranslated: {s}")

    def test_llm_prompts_respect_explicit_en_nl_de_language(self):
        for lang, expected_word in (("en", "English"), ("nl", "Dutch"), ("de", "German")):
            prompt = investigator.build_investigator_system_prompt("nonce123", lang=lang)
            self.assertIn(f"concise {expected_word}", prompt)
        self.assertIn("English", classify.second_opinion_system_prompt("en"))
        self.assertIn("Nederlands", classify.second_opinion_system_prompt("nl"))
        self.assertIn("German", classify.second_opinion_system_prompt("de"))
        self.assertIn("German", classify.system_prompt("de"))

    def test_portal_learning_and_investigated_localize_contact_kind_and_research(self):
        row = {
            "mailbox": "alice@example.com",
            "from_addr": "vendor@example.org",
            "from_domain": "example.org",
            "subject": "Invoice",
            "first_seen": 1700000000,
            "verdict": "review",
            "confidence": 0.72,
            "category": "bill",
            "model": "test-model",
            "measured": {"hits": ["wegwerp-e-maildomein (temp.example)"]},
            "contact": {"kind": "organisatie", "kind_source": "auto"},
            "investigator": {
                "contract_outcome": "keep_human",
                "verdict": "review",
                "confidence": 0.65,
                "summary": "Geen positief bewijs dat de waarschuwing verklaart.",
                "reasoning": ["Vastgelegd signaal: merk-domein faalt eigen DMARC"],
            },
        }
        with i18n.use_language("en"):
            html_en = portal_pages.mail_detail(row, ["alice"], "")
        self.assertIn("organization", html_en)
        self.assertNotIn(">organisatie<", html_en)
        self.assertIn("No positive evidence explaining away the warning.", html_en)
        self.assertIn("Recorded signal: brand domain failed its own DMARC", html_en)

        with i18n.use_language("de"):
            html_de = portal_pages.mail_detail(row, ["alice"], "")
        self.assertIn("Organisation", html_de)
        self.assertIn("Kein positiver Nachweis, der die Warnung entkräftet.", html_de)
        self.assertIn("Erfasstes Signal: Marken-Domain scheitert am eigenen DMARC", html_de)

    def test_decision_notices_research_heading_localized(self):
        row = {
            "kind": "research",
            "mailbox": "robin@example.com",
            "subject": "Invoice check",
            "research_summary": "Betaalgegevens wijken af",
        }
        en_msg = decision_notices.render("research", [row], 1, lang="en")
        de_msg = decision_notices.render("research", [row], 1, lang="de")
        nl_msg = decision_notices.render("research", [row], 1, lang="nl")
        self.assertIn("AI investigation — Payment details differ", en_msg)
        self.assertIn("KI-Untersuchung — Zahlungsdaten weichen ab", de_msg)
        self.assertIn("AI-onderzoek — Betaalgegevens wijken af", nl_msg)

    def test_decision_notices_explicit_lang_applies_to_mail_explanation(self):
        row = {
            "kind": "mail",
            "mailbox": "robin@example.com",
            "notice_sender": "Sender",
            "subject": "Notice test",
            "model_verdict": "safe",
            "category": "other",
            "decision_evidence": {
                "raises": [{
                    "before": "safe",
                    "floor": "review",
                    "reasons": ["Reply-To op vrije mail, anders dan From"],
                    "hits": ["Reply-To op vrije mail, anders dan From"],
                }],
                "display_risk": {
                    "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                    "spam_score": -1.0,
                    "asks_for": {"personal_data": False, "payment": False, "credentials": False, "attachment_open": False},
                    "has_attachments": False,
                },
            },
        }
        # Ambient language is 'en', explicit lang='de' must localize BOTH heading AND explanation.
        with i18n.use_language("en"):
            de_msg = decision_notices.render("mail", [row], 1, lang="de")
        self.assertIn("neue E-Mail-Entscheidung", de_msg)
        self.assertIn("Regel hat das Urteil erhöht", de_msg)
        self.assertIn("Reply-To verwendet eine Freemail-Adresse", de_msg)
        self.assertIn("Risikoprüfung", de_msg)

    def test_localize_is_strictly_linear_redos_free(self):
        import time
        adversarial = [
            "a" * 50_000,
            "eerste keer deze vorm bij deze afzender — nu: " + "x" * 50_000,
            "linktekst " + " loopt via clicktracker  naar " * 500 + " (mismatch)",
            "linktekst " + " wijst via x naar " * 500 + "\n",
            "displaynaam komt overeen met bekend contact op " + ", maar mail komt van " * 1000 + "\n",
            "AI second-opinion (95% legitiem): " + " Niet automatisch verlaagd (x" * 1000,
            "Hard signaal blijft staan: " + " DNS voor a.example: adres gevonden." * 1000 + "!",
        ]
        t0 = time.perf_counter()
        for payload in adversarial:
            localize_signal_text(payload, "en")
            localize_signal_text(payload, "de")
            localize_research_text(payload, "en")
            localize_research_text(payload, "de")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 200.0, f"Adversarial localization took {elapsed_ms:.1f} ms")

    def test_unified_investigations_hub_trilingual(self):
        expected = {
            "en": ("Investigations", "Deep AI", "IBAN Receipts", "Flag Checks", "Reset"),
            "nl": ("Onderzoeken", "Diep AI-onderzoek", "IBAN-verificaties", "Signaalcontroles", "Wis filters"),
            "de": ("Untersuchungen", "KI-Tiefenprüfung", "IBAN-Belege", "Regelprüfungen", "Zurücksetzen"),
        }
        empty_data = {
            "available": True,
            "runs": [],
            "counts_7d": {},
            "pending_receipts": [{"receipt_id": 1, "mailbox": "alice@example.com", "from_addr": "a@b.example",
                                  "iban": "NL91ABNA0417164300", "verified_domain": "b.example",
                                  "verified_url": "https://b.example/pay", "created_at": None}],
            "resolved_receipts": [],
            "outbox_30d": None,
            "quotas_7d": None,
            "has_more": False,
        }
        for lang, (nav_lbl, ai_lbl, iban_lbl, flags_lbl, reset_lbl) in expected.items():
            with i18n.use_language(lang):
                ai_html = portal_pages.investigated(empty_data, ["alice"], "", subtab="ai")
                iban_html = portal_pages.investigated(empty_data, ["alice"], "", subtab="iban")
                flags_html = decision_pages.investigations([], ["nieuwe_vorm"], ["alice"], "", "nieuwe_vorm", "", 0, pending_iban=1)
                for page_html in (ai_html, iban_html, flags_html):
                    self.assertIn(f'aria-current="page">{nav_lbl}</a>', page_html)
                    self.assertIn(ai_lbl, page_html)
                    self.assertIn(iban_lbl, page_html)
                    self.assertIn(flags_lbl, page_html)
                    self.assertIn('<span class="sub-tab-count">1</span>', page_html)
                    if lang in ("en", "de"):
                        for marker in DUTCH_LEAK_MARKERS:
                            self.assertNotIn(marker, page_html)
                self.assertIn(reset_lbl, flags_html)


from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()


if __name__ == "__main__":
    unittest.main()
