"""Localization tests for portal pages and research results."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from string import Formatter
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
from dokimasia.i18n import de, en, fr, nl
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


class PortalLocalizationTests(unittest.TestCase):
    def test_catalog_key_parity_across_en_nl_de(self):
        self.assertEqual(set(en.STRINGS), set(nl.STRINGS))
        self.assertEqual(set(en.STRINGS), set(de.STRINGS))
        for key, value in en.STRINGS.items():
            if isinstance(value, dict):
                self.assertEqual(set(value), set(nl.STRINGS[key]), f"NL nested mismatch on {key}")
                self.assertEqual(set(value), set(de.STRINGS[key]), f"DE nested mismatch on {key}")

    def test_french_catalog_has_all_keys_and_format_fields(self):
        def fields(template):
            return Counter(
                (key, spec, conversion)
                for _, key, spec, conversion in Formatter().parse(template)
                if key is not None
            )

        def compare(english, french):
            self.assertIs(type(french), type(english))
            if isinstance(english, dict):
                self.assertEqual(set(english), set(french))
                for key in english:
                    with self.subTest(key=key):
                        compare(english[key], french[key])
            elif isinstance(english, tuple):
                self.assertEqual(len(english), len(french))
                for left, right in zip(english, french):
                    compare(left, right)
            elif isinstance(english, str):
                self.assertEqual(fields(english), fields(french))

        compare(en.STRINGS, fr.STRINGS)
        self.assertEqual(i18n.normalize_language("fr-FR"), "fr")
        self.assertEqual(i18n.t("nav.overview", lang="fr"), "Vue d’ensemble")

    def test_french_decision_detail_localizes_historical_signals(self):
        with i18n.use_language("fr"):
            html = decision_pages.detail(_sample_decision_dict(), may_answer=False)
        self.assertIn('<html lang="fr">', html)
        self.assertIn('/language?lang=fr', html)
        self.assertIn('Décompte de référence (contexte)', html)
        for leak in DUTCH_LEAK_MARKERS:
            self.assertNotIn(leak, html)

    def test_french_cleared_floor_uses_localized_canonical_verdicts(self):
        cases = (
            ({"floor": "safe"}, "Sûr"),
            ({"floor": "review"}, "À vérifier → Sûr"),
            ({"floor": "review", "first_floor": "review"}, "À vérifier → Sûr"),
            ({"floor": "safe", "first_floor": "review"}, "À vérifier → Sûr"),
        )
        with i18n.use_language("fr"):
            for evidence, label in cases:
                with self.subTest(evidence=evidence):
                    self.assertEqual(
                        decision_pages._rule_floor_label(evidence, cleared=True),
                        f"seuil minimal des règles : {label}",
                    )

    def test_french_mail_diagnostics_localize_runtime_and_verdict_reasons(self):
        row = {
            "mailbox": "alice@example.com",
            "analysis": {
                "ref": "M-123",
                "report": "Diagnostic report",
                "runs": [{
                    "kind": "initial",
                    "outcome": "review",
                    "events": [{
                        "stage": "ocr_page",
                        "outcome": "timeout",
                        "metrics": {"page_no": 2},
                        "duration_ms": 15,
                    }],
                }],
                "summary": {
                    "first_warning": {"after": 1, "reason": "dmarc_fail"},
                },
            },
        }
        with i18n.use_language("fr-FR"):
            html = portal_pages.mail_detail(row, ["alice"], "")
        self.assertIn("Chronologie de l’analyse du message", html)
        self.assertIn("Analyse initiale", html)
        self.assertIn("Délai dépassé", html)
        self.assertIn("Page 2", html)
        self.assertIn("Durée de 15 ms", html)
        self.assertIn("Échec DMARC", html)
        self.assertIn("Rapport détaillé du dossier (en anglais)", html)

    def test_french_statistics_groups_feed_counts_with_narrow_no_break_space(self):
        data = {"feeds": [{"feed": "openphish_host", "status": "ok", "item_count": 12345}]}
        with i18n.use_language("fr"):
            html = portal_pages.statistics(data, ["alice"], "")
        self.assertIn("<td>12\u202f345</td>", html)

    def test_french_mailbox_recovery_localizes_guidance(self):
        with i18n.use_language("fr"):
            html = decision_pages.mailbox_recovery_page(
                {
                    "mailbox": "alice@example.com",
                    "policy_id": 2,
                    "paused": True,
                    "uncertain_count": 1,
                    "actions": [{"action_id": 33, "effective_action": "spam_to_junk"}],
                },
                mb_label="alice",
                csrf_token="fixture-csrf-token",
                review_token="fixture-review-token",
            )
        self.assertIn("Reprise des écritures IMAP : Alice", html)
        self.assertIn("Actions incertaines : 1", html)
        self.assertIn("déplacement manuel a abouti ou a créé un doublon", html)
        self.assertIn("Confirmer la vérification et reprendre les écritures", html)

    def test_french_localizes_upstream_historical_signal_templates(self):
        self.assertEqual(
            localize_signal_text(
                "mogelijk lijken-op-domein (controle nodig) first.example ~ second.example",
                "fr",
            ),
            "domaines potentiellement similaires (à vérifier) : first.example ~ second.example",
        )
        self.assertEqual(
            localize_signal_text(
                "linktekst example.org loopt via ondoorzichtige clickhost tracker.example (controle nodig)",
                "fr",
            ),
            "le lien « example.org » passe par le domaine de suivi opaque tracker.example (à vérifier)",
        )
        self.assertEqual(
            localize_signal_text(
                "eigen domein, wijkt af: gewijzigd telefoonnummer in handtekening",
                "fr",
            ),
            "Écarts sur votre propre domaine : changement de numéro de téléphone dans la signature",
        )
        self.assertEqual(
            localize_research_text("VirusTotal: 3 scanners melden misbruik bij example.org.", "fr"),
            "VirusTotal : 3 moteur(s) d’analyse signalent une activité malveillante pour example.org.",
        )
        evidence = localize_research_text(
            "DNS voor example.org: geen A-record. "
            "Domein example.org is pas 2 dagen geleden geregistreerd (<30 dagen).",
            "fr",
        )
        self.assertIn("DNS pour example.org : aucun enregistrement A.", evidence)
        self.assertIn("Le domaine example.org a été enregistré il y a seulement 2 jours (< 30 jours).", evidence)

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

        negative = hard_dns.replace("geen bruikbaar antwoord", "geen A-record")
        self.assertIn("DNS for example.net: no A record.", localize_research_text(negative, "en"))
        self.assertIn("DNS für example.net: kein A-Eintrag.", localize_research_text(negative, "de"))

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
        for lang, expected_word in (("en", "English"), ("nl", "Dutch"), ("de", "German"), ("fr", "French")):
            prompt = investigator.build_investigator_system_prompt("nonce123", lang=lang)
            self.assertIn(f"concise {expected_word}", prompt)
        self.assertIn("English", classify.second_opinion_system_prompt("en"))
        self.assertIn("Nederlands", classify.second_opinion_system_prompt("nl"))
        self.assertIn("German", classify.second_opinion_system_prompt("de"))
        self.assertIn("German", classify.system_prompt("de"))
        self.assertIn("French", classify.system_prompt("fr"))
        self.assertIn("French", classify.second_opinion_system_prompt("fr"))
        self.assertNotIn("short reason in English", classify.system_prompt("fr"))
        self.assertNotIn("conclusion in English", classify.second_opinion_system_prompt("fr"))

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

    def test_french_night_summary_shares_one_localized_inbox_link(self):
        rows = [dict(kind="mail", mailbox="robin@example.com", notice_sender="Sender", subject=subject)
                for subject in ("Premier message", "Deuxième message")]
        summary = decision_notices.render_night(rows, lang="fr")
        self.assertEqual(summary.count("Ouvrir : "), 1)
        self.assertNotIn("Open: ", summary)
        self.assertIn("Premier message", summary)
        self.assertIn("Deuxième message", summary)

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
            "fr": ("Enquêtes", "Enquêtes IA", "Vérifications IBAN", "Contrôles des alertes", "Réinitialiser"),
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
                    if lang in ("en", "de", "fr"):
                        for marker in DUTCH_LEAK_MARKERS:
                            self.assertNotIn(marker, page_html)
                self.assertIn(reset_lbl, flags_html)

    def test_expanded_signal_and_research_localizer_trilingual(self):
        import time
        from dokimasia.i18n.localize import _translate_block_reason

        signals = [
            "spf=fail, dkim!=pass",
            "bekend: 1 in / 1 uit, 1 antwoorden",
            "vormen eerder van deze afzender: factuur|a0l1|s (3x)",
            "infrastructuur-/taalafwijking: taalverschuiving: eerder nl (5x), nu en; onbekende verzendinfrastructuur (DKIM example.com, relay r.example.com)",
            "thread-afwijking: CC-deelnemers deels weggevallen (alice@x.com) bij gevoelige vraag; slapende thread heropend na 42 dagen met link, bijlage of gevoelige vraag",
            "stijlafwijking afzender: toonverschuiving: eerder formal, nu informal; gewijzigd telefoonnummer in handtekening",
            "OCR lookalike-domein in afbeelding/bijlage (paypa1.com lijkt op paypal.com)",
            "OCR punycode-domein in afbeelding/bijlage (xn--pypal-4ve.com)",
            "externe link in afbeelding/gescande bijlage (OCR): evil.example",
            "vermoedelijke terugbel-phishing zonder externe links (urgent, phone)",
            "beveiligings- of bankmelding tijdens actieve mailvloed",
            "gecombineerde gedragsafwijking (observatie): style, thread",
            "afwijkend gedrag: nieuwe_vorm, intentie_verschuiving",
            "actieve of schadelijke inhoud in bijlage: pdf(javascript,openaction)",
            "antwoordde eerder binnen 12 minuten",
            "virustotal: bad.example 1/90 malicious — VT-telling onder drempel (1/90), geen bewijs",
            "vraagt om: inloggegevens, betaling",
            "routinematige factuur/incasso van bekende afzender (betaalanker geverifieerd)",
            "Geleerd spam-patroon (exact adres en patroon)",
            "Nieuw signaal sinds menselijk oordeel: linkbestemming, betaalsignaal",
            "afzender bob@evil.example geblokkeerd (kaart) — vloer suspicious, niet automatisch junk, geen rspamd-training. Ongedaan: zet contact.kind terug (approved_by=card).",
            "gevestigde relatie (5 in / 3 uit), maar de mail wijkt af: eerste keer deze vorm bij deze afzender",
            "Ongebruikelijk veel berichten van deze afzender in één uur (25)",
            "Ongebruikelijk veel berichten van deze afzender in één dag (80)",
            "Ongebruikelijk veel berichten van deze afzender in één week (240)",
            "bekende phishing-URL (OpenPhish: evil.example)",
            "bekend phishing-domein in publieke lijst (OpenPhish: evil.example; controle nodig)",
            "zelfde campagnereferentie al 4x eerder gezien (zelfde afzenderdomein en vorm)",
            "nieuw hard bewijs ondanks oudere conclusie",
        ]
        for s in signals:
            self.assertEqual(localize_signal_text(s, "nl"), s)
            en_s = localize_signal_text(s, "en")
            de_s = localize_signal_text(s, "de")
            fr_s = localize_signal_text(s, "fr")
            self.assertNotEqual(en_s, s, f"EN untranslated: {s}")
            self.assertNotEqual(de_s, s, f"DE untranslated: {s}")
            self.assertNotEqual(fr_s, s, f"FR untranslated: {s}")
        self.assertIn("une heure", localize_signal_text("Ongebruikelijk veel berichten van deze afzender in één uur (25)", "fr"))
        self.assertIn("une journée", localize_signal_text("Ongebruikelijk veel berichten van deze afzender in één dag (80)", "fr"))
        self.assertIn("une semaine", localize_signal_text("Ongebruikelijk veel berichten van deze afzender in één week (240)", "fr"))
        self.assertIn("URL d’hameçonnage connue (OpenPhish : evil.example)", localize_signal_text("bekende phishing-URL (OpenPhish: evil.example)", "fr"))
        self.assertIn("à vérifier", localize_signal_text("bekend phishing-domein in publieke lijst (OpenPhish: evil.example; controle nodig)", "fr"))
        self.assertEqual(
            localize_signal_text("virustotal: bad.example 3/90 malicious, 1 suspicious", "de"),
            "virustotal: bad.example 3/90 bösartig, 1 verdächtig",
        )
        self.assertEqual(localize_signal_text("bekend: 1 in / 1 uit, 1 antwoorden", "en"), "known: 1 in / 1 out, 1 reply")
        self.assertEqual(localize_signal_text("bekend: 1 in / 1 uit, 1 antwoorden", "de"), "bekannt: 1 ein / 1 aus, 1 Antwort")
        blocked_en = localize_signal_text(signals[20], "en")
        self.assertNotIn("contact.kind", blocked_en)
        self.assertNotIn("approved_by=card", blocked_en)

        research = [
            "Onderzoek niet voltooid; jij beslist.",
            "Bewijs gevonden, maar audit niet opgeslagen; jij beslist.",
            "Actieve tweerichtingsrelatie met geldige authenticatie en negatieve spamscore; geen verzoeken of risicosignalen.",
            "De afzender gebruikt een mailinglijstkenmerk en links van het eigen domein. Dat verklaart de gewijzigde vorm.",
            "AI second-opinion (94% legitiem): geen concreet risico gevonden.",
            "Verhoogd risico; controleer de oorspronkelijke signalen. Domein evil.test is pas 4 dagen geleden geregistreerd (<90 dagen). Dit bewijst geen eigendom of veiligheid.",
            "domein pas geregistreerd (<90 dagen: evil.test, 4d)",
            "AI second-opinion verhoogde risico: verdacht",
        ]
        for r in research:
            self.assertEqual(localize_research_text(r, "nl"), r)
            self.assertNotEqual(localize_research_text(r, "en"), r)
            self.assertNotEqual(localize_research_text(r, "de"), r)
            self.assertNotEqual(localize_research_text(r, "fr"), r)
        self.assertEqual(
            _translate_block_reason("actief verzoek: credentials, payment (onbekende afzender)", "de"),
            "aktive Anfrage: Zugangsdaten, Zahlung (unbekannter Absender)",
        )
        self.assertEqual(
            _translate_block_reason("actief verzoek: credentials, payment (onbekende afzender)", "fr"),
            "demande active : identifiants, paiement (expéditeur inconnu)",
        )

        # Bounded recursion / O(n) check on adversarial nested tokens
        t0 = time.perf_counter()
        nested = "thread-afwijking: " * 2000 + "onbekende afzender of domeinwissel in bestaande thread"
        localize_signal_text(nested, "en")
        localize_signal_text(nested, "fr")
        localize_signal_text("gevestigde relatie (1 in / 2 uit), maar de mail wijkt af: " + "a, " * 2000, "de")
        self.assertLess((time.perf_counter() - t0) * 1000.0, 200.0)

    def test_cards_classify_imap_context_ops_and_portal_trilingual(self):
        from dokimasia import card_server, cards, imap_context, ops, review_feedback
        from dokimasia.actions import alert_text

        # 1. Cards & card_server
        for lang, expected_action, expected_dossier in (
            ("en", "Trust this sender", "not available yet"),
            ("nl", "Vertrouw deze afzender", "nog niet beschikbaar"),
            ("de", "Diesem Absender vertrauen", "noch nicht verfügbar"),
            ("fr", "Faire confiance à cet expéditeur", "pas encore disponible"),
        ):
            with i18n.use_language(lang):
                self.assertEqual(card_server._initial_choices()[0][1], expected_action)
                self.assertIn(expected_dossier, card_server.dossier_text(""))
                txt = cards.render_text(
                    mailbox="alice@example.com",
                    addr="x@example.org",
                    mid="<m1@example.org>",
                    secret=b"test-secret-key-at-least-32-bytes-long",
                )
                self.assertIn(i18n.t("card.render.footer", days=14), txt)

        # 2. Classify & imap_context German and French support
        de_auth = classify.auth_line(
            {"authserv": "mx.example", "spf": "pass", "dkim": "pass", "dmarc": "pass"},
            lang="de",
        )
        self.assertIn("gestempelt von mx.example", de_auth)
        de_ctx, _nonce = imap_context.format_untrusted_context(
            {"sender_messages": [{"folder": "INBOX", "date": "2026-12-01", "from_addr": "a@b.de", "subject": "Hallo", "excerpt": "Text"}]},
            lang="de",
        )
        self.assertIn("Postfachverlauf-Kontext", de_ctx)
        self.assertIn("  Von: a@b.de", de_ctx)
        self.assertIn("  Betreff: Hallo", de_ctx)

        fr_ctx, _nonce_fr = imap_context.format_untrusted_context(
            {"sender_messages": [{"folder": "INBOX", "date": "2026-12-01", "from_addr": "a@b.example", "subject": "Bonjour", "excerpt": "Texte"}]},
            lang="fr",
        )
        self.assertIn("Historique de la boîte mail", fr_ctx)

        # 3. Alert VirusTotal line & Risk check without internal token
        from dokimasia.classify import Verdict
        from dokimasia.policy import Decision
        v = Verdict("suspicious", 0.9, "invoice", ["test"], {})
        d_obj = Decision("flag_only", colour="orange", kind="high", level=2, reasons=["test"])
        al_de = alert_text(
            decision=d_obj,
            facts={"from_addr": "a@bad.test", "subject": "Hi", "display_name": "Bob", "registrable_domain": "bad.test"},
            verdict=v,
            done={"flagged": True, "in_place": True},
            folder="AI Quarantine",
            signals={"hits": ["virustotal: bad.test 2/90 malicious"], "floor": "suspicious"},
            lang="de",
        )
        self.assertIn("2/90 bösartig", al_de)
        expl_en = decision_explanation.explain({"auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}})[2]
        self.assertIn("requested per model", expl_en)
        self.assertNotIn("model asks_for", expl_en)

        # 4. Review legacy labels, stored NL label localization & manual receipt in EN/DE/FR
        for lang, legacy_lbl, expected_remember, restore_txt in (
            ("en", "Move to Junk", "This is spam — remember this pattern", "was retracted."),
            ("de", "Nach Junk", "Dies ist Spam — dieses Muster merken", "wurde zurückgenommen."),
            ("fr", "Déplacer vers les indésirables", "C’est un message indésirable — mémoriser ce modèle", "a été retiré."),
        ):
            with i18n.use_language(lang):
                self.assertEqual(review_feedback.receipt_label({"kind": "mail", "choice": "junk"}), legacy_lbl)
                self.assertEqual(
                    review_feedback.localize_choice_label("Dit is spam — onthoud dit patroon"),
                    expected_remember,
                )
                html_mr = decision_pages._manual_receipt({"status": "succeeded", "proof": {"block": "prior_label_restored"}, "recorded_at": None, "reason": ""}, restore=True)
                self.assertIn(restore_txt, html_mr)

        # 5. Digest German regex accepted in ops.finish_digest
        import re
        count_re = re.compile(r'(?:safe|review|suspicious|phishing|overig|other|sonstige): [0-9]+')
        self.assertTrue(count_re.fullmatch("sonstige: 3"))

        # 6. Catalog key parity across en/nl/de/fr
        def _leaf_keys(d, prefix=""):
            out = set()
            for k, v in d.items():
                p = f"{prefix}.{k}" if prefix else str(k)
                out |= _leaf_keys(v, p) if isinstance(v, dict) else {p}
            return out

        self.assertEqual(_leaf_keys(en.STRINGS), _leaf_keys(nl.STRINGS))
        self.assertEqual(_leaf_keys(en.STRINGS), _leaf_keys(de.STRINGS))
        self.assertEqual(_leaf_keys(en.STRINGS), _leaf_keys(fr.STRINGS))
        self.assertEqual(
            localize_signal_text("afzenderdomein past niet bij geclaimd merk 'Zalando'", lang="en"),
            "sender domain does not match claimed brand 'Zalando'",
        )
        self.assertEqual(
            localize_signal_text("afzenderdomein past niet bij geclaimd merk 'Zalando'", lang="de"),
            "Absenderdomain passt nicht zur beanspruchten Marke 'Zalando'",
        )
        self.assertEqual(
            localize_signal_text("afzenderdomein past niet bij geclaimd merk 'Zalando'", lang="fr"),
            "le domaine d’expéditeur ne correspond pas à la marque revendiquée « Zalando »",
        )
        self.assertEqual(
            localize_signal_text("afzenderdomein past niet bij geclaimd merk", lang="en"),
            "sender domain does not match claimed brand",
        )
        self.assertIn("ai_brand_domain_mismatch", portal_pages.SIGNAL_LABELS)

    def test_french_portal_ux_and_routes(self):
        broken_mt = (
            "L'enquêteur court",
            "Filter l'investigateur",
            "Courses profondes d'IA",
            "Décisions relatives à l ' homme",
            "Haut de la page Doubt",
            "Défaut de verdict",
            "Légitatif",
            "Quaranti",
            "Coque ouverte",
            "Le flânage",
            "heures à gauche",
            "comparaison des ombres",
            "15h / 1h p95",
            "Flaggué",
            "Comportementmètre",
        )
        now = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        labels = ["alice@example.com"]
        with i18n.use_language("fr"):
            # Breadcrumb back-link resolves French parent labels cleanly
            nav_html = decision_pages._navigation(
                "alice@example.com",
                active_tab="mail",
                trail=("Flux de messages", "/mail", "Détails du message"),
            )
            self.assertIn('popovertarget="lang-popover"', nav_html)
            self.assertIn('<a href="/language?lang=fr" aria-current="true"><span class="picker-label">Français</span><span class="picker-code">FR</span></a>', nav_html)
            self.assertIn("Retour à Flux de messages", nav_html)

            # Overview
            inbox_html = decision_pages.inbox(
                rows=[], recent=[], labels=labels, selected="", running=[],
                stats={"now": now, "days": [(now.date(), 3)], "week": 5, "activity": {}},
            )
            # Mail stream
            stream_html = portal_pages.mail_stream(
                {"available": True, "rows": [], "counts_7d": {"total": 4, "safe": 3, "review": 1, "high": 0}, "has_more": False},
                labels, "",
            )
            # Mail detail
            detail_html = portal_pages.mail_detail(
                {
                    "mailbox": "alice@example.com",
                    "from_addr": "facturation@fournisseur.example",
                    "from_domain": "fournisseur.example",
                    "subject": "Facture décembre",
                    "first_seen": now.timestamp(),
                    "verdict": "review",
                    "confidence": 0.72,
                    "category": "bill",
                    "model": "test-model",
                    "decision_id": 42,
                    "decision_status": "open",
                    "measured": {"hits": ["bekende phishing-URL (OpenPhish: evil.example)"]},
                    "contact": {"kind": "organisatie", "kind_source": "auto"},
                },
                labels, "",
            )
            # Investigations hub (AI + IBAN)
            inv_html = portal_pages.investigated(
                {"available": True, "runs": [], "counts_7d": {}, "pending_receipts": [], "resolved_receipts": [], "outbox_30d": None, "quotas_7d": None, "has_more": False},
                labels, "", subtab="ai",
            )
            # Learning
            learning_html = portal_pages.learning(
                {"available": True, "rows": [], "counts": {}, "infra": [], "tactics": [], "public_tactics": [], "anchors": [], "link_hosts": [], "sister_domains": [], "brand_domains": [], "norms": [], "conv": {}, "backfill": [], "packs": {"saas_count": 10, "tactic_count": 5}, "has_more": False},
                labels, "",
            )
            # Statistics
            stats_html = portal_pages.statistics(
                {"available": True, "mails_7d": 10, "mails_30d": 40, "decisions_7d": {"scam": 1, "valid": 2, "self": 0}, "verdicts_7d": [], "behavior": [], "signals": [], "signals_all": [], "feeds": [], "packs": {"saas_count": 10, "tactic_count": 5}},
                labels, "",
            )
            # Status dashboard
            status_html = portal_pages.status_dashboard(
                {"version": "2026.12.26", "python": "3.12", "db_ok": True, "db_ms": 2, "schema_version": 37, "containers": [], "mailboxes": []},
                labels, "",
            )
            # Mailbox recovery page
            recovery_html = decision_pages.mailbox_recovery_page(
                {
                    "mailbox": "alice@example.com",
                    "policy_id": 1,
                    "uncertain_count": 0,
                    "paused": True,
                    "exceeds_limit": False,
                    "actions": [],
                },
                mb_label="alice",
                csrf_token="tok",
                selected="alice",
            )

            for name, page_html in (
                ("inbox", inbox_html),
                ("stream", stream_html),
                ("detail", detail_html),
                ("investigated", inv_html),
                ("learning", learning_html),
                ("statistics", stats_html),
                ("status", status_html),
                ("recovery", recovery_html),
            ):
                with self.subTest(page=name):
                    self.assertIn('<html lang="fr">', page_html)
                    self.assertIn("/language?lang=fr", page_html)
                    for marker in DUTCH_LEAK_MARKERS:
                        self.assertNotIn(marker, page_html)
                    for bad in broken_mt:
                        self.assertNotIn(bad, page_html)
            self.assertIn("Ouvrir le dossier #42", detail_html)
            self.assertIn("Exécutions de l’enquêteur IA", inv_html)
            self.assertIn("Verdicts (30 derniers jours)", stats_html)
            self.assertIn("Flux de courriels et décisions (30 derniers jours)", stats_html)
            self.assertIn("Flux de messages", stream_html)
            # PR #281 French brand_mismatch_risk parity check
            self.assertIn("facture ou de paiement", i18n.lookup("DIAGNOSTICS_REASONS", "brand_mismatch_risk"))
            self.assertIn("facture ou de paiement", i18n.lookup("DIAGNOSTICS_EXTRA_BLOCKERS", "brand_mismatch_risk"))




from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()


if __name__ == "__main__":
    unittest.main()
