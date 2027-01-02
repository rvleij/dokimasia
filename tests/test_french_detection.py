"""French region regression tests for existing detection entry points."""
import unittest
from email.message import EmailMessage
from dokimasia import (
    baseline, brand_domains, classify, detection_packs, escalation, features,
    imap_context, relation_facts, signals, taxonomy,
)


class FrenchDetectionTests(unittest.TestCase):
    def test_french_tactics_require_multiple_cues_and_external_link(self):
        rules = detection_packs.load_tactic_packs(("tactics_community",))
        examples = (
            ("ameli", "Carte Vitale", "Veuillez renouveler votre carte."),
            ("caf", "Prime CAF", "Confirmer vos coordonnées bancaires."),
            ("impots", "Remboursement d'impôt", "Confirmer votre carte bancaire."),
            ("chronopost", "Chronopost", "Régler les frais de livraison."),
            ("antai", "Avis de contravention", "Régler votre amende."),
            ("critair", "Crit’Air", "Pour éviter une majoration, suivez le lien."),
        )
        for name, subject, body in examples:
            with self.subTest(name=name):
                hit_id = f"fr_{name}_impersonation"
                hits = detection_packs.evaluate_tactic_rules(rules, subject=subject, body=body,
                                                            has_external_link=True, lang="fr")
                self.assertIn(hit_id, [hit["id"] for hit in hits])
                self.assertTrue(all(hit["severity"] == "soft" for hit in hits))
                self.assertNotIn(hit_id, [hit["id"] for hit in detection_packs.evaluate_tactic_rules(
                    rules, subject=subject, body=body, has_external_link=False, lang="fr")])
                self.assertNotIn(hit_id, [hit["id"] for hit in detection_packs.evaluate_tactic_rules(
                    rules, subject=subject, body="Bonjour", has_external_link=True, lang="fr")])

    def test_french_brands_do_not_share_government_or_consumer_domain_trust(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        self.assertIn("ameli.fr", brands["Ameli"])
        self.assertIn("assurance-maladie.fr", brands["Ameli"])
        self.assertIn("certificat-air.gouv.fr", brands["Crit'Air"])
        self.assertEqual(features.registrable_domain("www.impots.gouv.fr"), "impots.gouv.fr")
        self.assertNotEqual(features.registrable_domain("www.impots.gouv.fr"),
                            features.registrable_domain("www.certificat-air.gouv.fr"))
        for domain in ("orange.fr", "outlook.fr", "live.fr", "yahoo.fr", "hotmail.fr"):
            self.assertTrue(features.is_shared_sender_domain(domain))
        for text in ("Credit Agricole", "Cre\u0301dit Agricole", "Crédi\u200bt Agr\u0456cole"):
            self.assertTrue(features.mentions_brand(text, ("Crédit Agricole",)))
        self.assertFalse(features.mentions_brand("Crédit Agricoles", ("Crédit Agricole",)))
        self.assertTrue(features.mentions_brand("Caisse d'Epargne", ("Caisse d'Épargne",)))
        obfuscated = signals.rule_signals(self._mail("orange.fr", "Crédi\u200bt Agr\u0456cole"),
                                          brand_domains=brands)
        self.assertIn("mixed_script_display", obfuscated["signal_codes"])
        self.assertIn("brand_mismatch", obfuscated["signal_codes"])
        self.assertTrue(features.is_shared_mailbox_domain("laposte.net"))
        self.assertNotIn("laposte.net", brands["La Poste"])

    def test_french_callback_flood_and_subject_prefixes(self):
        body = "Renouvellement automatique. Appelez-nous immédiatement au 01 23 45 67 89."
        callback = features.extract_callback_signals(body)
        self.assertTrue(callback["matched"])
        self.assertNotIn("01 23 45 67 89", str(callback))
        self.assertFalse(features.extract_callback_signals(body + " https://example.test/")["matched"])
        self.assertTrue(features.is_security_or_financial_alert("Alerte de sécurité", ""))
        registry = brand_domains.load_brand_registry(("fr",))
        self.assertTrue(features.is_security_or_financial_alert(
            "Votre paiement", "", from_domain="info.ameli.fr", brand_domains=registry))
        self.assertFalse(features.is_security_or_financial_alert(
            "Votre paiement", "", from_domain="unrelated.example", brand_domains=registry))
        self.assertEqual(features.subject_key("TR: Rép: Votre facture"), "votre facture")
        self.assertTrue(features.has_reply_prefix("Réf: Votre facture"))
        self.assertFalse(features.has_reply_prefix("TR: Votre facture"))

    def test_french_taxonomy_and_untrusted_context(self):
        examples = (
            ("TR: Rép: confirmation de rendez-vous", "appointment"),
            ("Contrat d’assurance", "insurance/policy"),
            ("Avis d’imposition", "government/tax"),
            ("Offre d'emploi", "work/recruiting"),
            ("Lettre d'information", "newsletter/marketing"),
        )
        for subject, intent in examples:
            with self.subTest(subject=subject):
                msg = EmailMessage()
                msg['Subject'] = subject
                self.assertEqual(baseline.normalise_subject_key(subject), relation_facts.normalise(subject))
                self.assertEqual(baseline.live_shape(msg, "sender@example.test", "example.test")[1], intent)
                _, hit = relation_facts.header_form(subject, "sender@example.test", "example.test", "text/plain", False, False, "i")
                self.assertEqual(hit[0], intent)
        self.assertNotEqual(taxonomy.rule_intent({"subj_key": "manufacture of furniture", "has_attach": True}), ("invoice", "invoice-subject-fr"))
        self.assertEqual(taxonomy.rule_intent({"from_dom": "ameli.fr"})[0], "healthcare")
        block, nonce = imap_context.format_untrusted_context({"thread_messages": [
            {"subject": "Bonjour", "from_addr": "sender@example.test", "excerpt": "Texte"}
        ]}, lang="fr")
        self.assertIn("DONNÉES NON FIABLES", block)
        self.assertIn(f"<UNTRUSTED_IMAP_HISTORY_{nonce}>", block)
        self.assertIn(f"</UNTRUSTED_IMAP_HISTORY_{nonce}>", block)
        self.assertIn("Objet : Bonjour", block)

    @staticmethod
    def _mail(domain, display="Newsletter", subject="Bonjour", href=""):
        msg = EmailMessage()
        msg["From"] = f"{display} <notice@{domain}>"
        msg["Subject"] = subject
        msg["Authentication-Results"] = f"mail.example.com; dmarc=pass header.from={domain}; spf=pass; dkim=pass"
        if href:
            msg.set_content(f'<a href="{href}">https://assurance-maladie.fr/</a>', subtype="html")
        else:
            msg.set_content("Bonjour, voici les dernières nouvelles.")
        return msg

    def test_authenticated_french_owners_and_failed_brand_auth(self):
        french = brand_domains.load_brand_packs(("fr",))
        opts = dict(brand_domains=brand_domains.load_brand_packs(("global", "fr")))
        for name, domains in french.items():
            for domain in domains:
                with self.subTest(name=name, domain=domain):
                    msg = self._mail(domain, name)
                    self.assertEqual(signals.rule_signals(msg, **opts)["floor"], "safe")
        msg = self._mail("ameli.fr", "Ameli")
        msg.replace_header("Authentication-Results",
                           "mail.example.com; dmarc=fail header.from=ameli.fr; spf=fail; dkim=fail")
        failed = signals.rule_signals(msg, **opts)
        self.assertIn("brand_dmarc_fail", failed["signal_codes"])
        self.assertTrue(failed["hard"])

    def test_french_senders_follow_shared_lookalike_rules(self):
        brands = brand_domains.load_brand_packs(("global", "fr", "nl"))
        # Standard-tier utilities share the same exact-SLD review path as other packs.
        for domain in ("enac.fr", "engine.com", "party.com", "edf.org"):
            with self.subTest(domain=domain):
                plain = signals.rule_signals(self._mail(domain), brand_domains=brands)
                self.assertFalse(plain["hard"], plain["hard_hits"])
                self.assertEqual(plain["floor"], "review")
                self.assertIn("lookalike_domain_soft", plain["signal_codes"])
        for domain, display in (("enac.fr", "FNAC"), ("edf.org", "EDF"),
                                ("caf.com", "Newsletter"), ("abnamr0.nl", "Newsletter")):
            with self.subTest(domain=domain, display=display):
                hit = signals.rule_signals(self._mail(domain, display), brand_domains=brands)
                self.assertTrue(hit["hard"])
                self.assertIn("lookalike_domain", hit["signal_codes"])

    def test_french_destination_lookalikes_are_hard_without_brand_claims(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        sender = "unrelated-example.com"
        for host in ("amelii.fr", "chronopostt.fr", "lapostee.fr", "ameli-vitale.fr",
                     "caf-allocation.fr", "antai-amende.fr", "impots-gouv-fr.com"):
            for code, options in (
                ("qr_lookalike_domain", {"qr_hosts": [host]}),
                ("ocr_lookalike_domain", {"attachment_findings": {"ocr_link_hosts": [host]}}),
                ("link_text_mismatch", {}),
                ("link_text_mismatch", {"trusted_link_hosts": [(sender, host)]}),
            ):
                with self.subTest(host=host, code=code, options=options):
                    msg = self._mail(sender, subject="Action requise")
                    if code == "link_text_mismatch":
                        msg.set_content(f'<a href="https://{host}/">https://{sender}/</a>', subtype="html")
                    hit = signals.rule_signals(msg, brand_domains=brands, **options)
                    self.assertIn(code, hit["signal_codes"])
                    self.assertEqual(hit["floor"], "suspicious")
                    self.assertTrue(hit["hard"])
                    self.assertNotIn("link_host_candidates", hit)

    def test_regional_spoof_cues_and_unauthenticated_domains_stay_hard(self):
        brands = brand_domains.load_brand_packs(("fr",))
        opts = dict(brand_domains=brands)
        for domain in ("amel1.fr", "ameli-paiement.fr", "credit-agricole.net"):
            with self.subTest(domain=domain):
                sender = signals.rule_signals(self._mail(domain), **opts)
                self.assertTrue(sender["hard"])
                self.assertIn("lookalike_domain", sender["signal_codes"])
                qr = signals.rule_signals(self._mail("example.org"), qr_hosts=[domain], **opts)
                self.assertIn("qr_lookalike_domain", qr["signal_codes"])
                self.assertTrue(qr["hard"])
        unverified = self._mail("caf.com")
        del unverified["Authentication-Results"]
        self.assertTrue(signals.rule_signals(unverified, **opts)["hard"])
        claimed = self._mail("caf.com")
        claimed.set_content("Votre dossier CAF est disponible.")
        self.assertTrue(signals.rule_signals(claimed, **opts)["hard"])

    def test_authenticated_distance_one_sender_rechecks_the_first_sensitive_request(self):
        brands = brand_domains.load_brand_packs(("fr",))
        opts = dict(brand_domains=brands)
        for pivot in (False, True):
            with self.subTest(pivot=pivot):
                for turn in range(3):
                    request = pivot and turn == 2
                    msg = self._mail("enac.fr")
                    if request:
                        msg.set_content("Veuillez confirmer votre mot de passe.")
                    sig = signals.rule_signals(msg, history_hits=turn, sent_to=turn, **opts)
                    verdict = classify.Verdict(verdict="safe", confidence=0.9, asks_for={"credentials": request})
                    final, decision = escalation.contact_decision(verdict, sig, {"evidence": []})
                    self.assertEqual(final["hard"], request)
                    self.assertEqual(decision.level, 2 if request else 1)
                    code = "lookalike_domain" if request else "lookalike_domain_soft"
                    self.assertIn(code, final["signal_codes"])
                    self.assertNotIn("mot de passe", str(decision.reasons))

    def test_french_reply_route_requires_an_independent_sender_for_compound_veto(self):
        for sender, independent in (("example.org", True), ("orange.fr", False)):
            with self.subTest(sender=sender):
                msg = self._mail(sender)
                self.assertNotIn("freemail_reply_to", signals.rule_signals(msg)["signal_codes"])
                msg["Reply-To"] = "support@laposte.net"
                sig = signals.rule_signals(msg, history_hits=5, sent_to=4)
                self.assertIn("freemail_reply_to", sig["signal_codes"])
                self.assertEqual(bool(sig.get("independent_reply_redirect")), independent)

    def test_french_registry_resolves_aliases_only_in_the_active_pack(self):
        french = brand_domains.load_brand_registry(("fr",))
        other = brand_domains.load_brand_registry(("global", "nl", "de"))
        for alias, name, domain in (("Assurance Maladie", "Ameli", "ameli.fr"),
                                    ("Colissimo", "La Poste", "laposte.fr"),
                                    ("impots.gouv.fr", "DGFiP", "impots.gouv.fr")):
            with self.subTest(alias=alias):
                self.assertEqual(french.claimed(alias), (name,))
                self.assertEqual(french.owners(domain, exclusive=True), {name.casefold()})
                self.assertFalse(other.claimed(alias))
                self.assertFalse(other.owners(domain, exclusive=True))
                spoof = signals.rule_signals(self._mail("orange.fr", alias), brand_domains=french)
                self.assertIn("brand_mismatch", spoof["signal_codes"])
        for text in ("caf.fr", "caf paiement", "caf sécurité"):
            self.assertIn("CAF", french.claimed(text))
        self.assertNotIn("CAF", french.claimed("Caf. Dupont"))

    def test_same_verified_french_brand_aliases_do_not_break_sister_link(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        self.assertEqual(signals.brand_owners("assurance-maladie.fr", brands), {"ameli"})
        self.assertEqual(signals.brand_owners("ameli.fr", brands), {"ameli"})
        safe = signals.rule_signals(self._mail("app.assurance-maladie.fr", "Assurance Maladie", href="https://ameli.fr/"), brand_domains=brands)
        self.assertFalse(safe["hard"], safe["hard_hits"])
        bad = signals.rule_signals(self._mail("app.assurance-maladie.fr", "Assurance Maladie", href="https://fake.example/"), brand_domains=brands)
        self.assertIn("link_text_mismatch", bad["signal_codes"])
        self.assertTrue(bad["hard"])
        brands["Assurance Maladie"] = (*brands["Ameli"], "unrelated.example")
        self.assertEqual(signals.brand_owners("ameli.fr", brands), {"ameli", "assurance maladie"})

    def test_authenticated_contact_pivot_to_french_qr_lookalike(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        for history in (False, True):
            for compromised in (False, True):
                for turn in range(3):
                    with self.subTest(history=history, compromised=compromised, turn=turn):
                        msg = self._mail("supplier.example")
                        request = compromised and turn == 2
                        if request:
                            msg.set_content("Veuillez confirmer votre mot de passe.")
                        elif turn == 2:
                            msg.set_content("Pourriez-vous avancer la réunion à samedi ?")
                        count = turn if history else 0
                        sig = signals.rule_signals(
                            msg, brand_domains=brands, history_hits=count, sent_to=count,
                            qr_hosts=["amelii.fr"] if request else (),
                        )
                        verdict = classify.Verdict(verdict="safe", confidence=0.9,
                                                   asks_for={"credentials": request})
                        final, decision = escalation.contact_decision(
                            verdict, sig, {"evidence": [], "first_contact": not count, "kind": "A"},
                        )
                        self.assertEqual(decision.level, 2 if request else 0)
                        self.assertEqual(final["hard"], request)
                        self.assertEqual("qr_lookalike_domain" in final["signal_codes"], request)
                        self.assertEqual("amelii.fr" in str(decision.reasons), request)
                        self.assertNotIn("mot de passe", str(decision.reasons))

    def test_french_autopay_action_links_and_anchors_blocked(self):
        from dokimasia import investigator

        # Benign French info link stays clean for Option 3B autopay clearance
        ok = investigator._autopay_brand_links_clean(
            links=[{"href": "https://fournisseur.example/faq/prelevement", "anchor": "En savoir plus"}],
            sender_domain="fournisseur.example",
            sender_reg="fournisseur.example",
            established_link_hosts=frozenset({"fournisseur.example"}),
        )
        self.assertTrue(ok)

        # French action paths, query params, and anchor texts must be rejected
        for href, anchor in (
            ("https://fournisseur.example/connexion", "Accès"),
            ("https://fournisseur.example/payer/facture", "Facture"),
            ("https://fournisseur.example/remboursement", "Info"),
            ("https://fournisseur.example/espace?action=annuler", "Info"),
            ("https://fournisseur.example/info", "Payer maintenant"),
            ("https://fournisseur.example/info", "Se connecter"),
            ("https://fournisseur.example/info", "Résilier"),
            ("https://fournisseur.example/info", "Resilier"),
            ("https://fournisseur.example/info", "Mettre a jour la carte"),
        ):
            with self.subTest(href=href, anchor=anchor):
                clean = investigator._autopay_brand_links_clean(
                    links=[{"href": href, "anchor": anchor}],
                    sender_domain="fournisseur.example",
                    sender_reg="fournisseur.example",
                    established_link_hosts=frozenset({"fournisseur.example"}),
                )
                self.assertFalse(clean, f"Expected French action link rejected: {href} / {anchor}")

    def test_french_features_sensors_and_imap_folder_safety(self):
        from dokimasia import actions, imap_client, instance, sent_watch

        # 1. Dual-use French consumer service addresses
        self.assertTrue(features.dual_use_sender_context("facturation@orange.fr"))
        self.assertTrue(features.dual_use_sender_context("serviceclient@laposte.net"))
        self.assertTrue(features.is_shared_sender_domain("google.fr"))

        # 2. French quoted/forwarded headers stripped cleanly
        stripped = features._strip_quoted_plain_lines(
            "Bonjour,\n---- Message d'origine ----\nAncien texte\n---- Message transféré ----\nAutre"
        )
        self.assertEqual(stripped.strip(), "Bonjour,")

        # 3. French callback lure phrases present (synced with PR #281)
        for phrase in ("prélèvement non autorisé", "résilier votre abonnement", "demande de remboursement"):
            self.assertIn(phrase, features._CALLBACK_LURE_PHRASES)

        # 4. French preheader sensitive regex & footer tokens
        self.assertIsNotNone(features._PREHEADER_SENSITIVE_RE.search("Saisissez votre mot de passe pour valider le virement"))
        self.assertIsNotNone(features._PREHEADER_SENSITIVE_RE.search("Connexion requise pour consulter votre facture"))
        self.assertIn("/confidentialite", features._FOOTER_PATH_TOKENS)
        self.assertIn("mentions légales", features._FOOTER_ANCHOR_TOKENS)

        # 5. French IMAP folder safety & discovery
        for forbidden in ("Courrier indésirable", "Indésirables", "Éléments supprimés", "Pourriel", "Corbeille"):
            self.assertTrue(actions.is_forbidden_folder(forbidden), forbidden)
        self.assertTrue(actions.is_trash_folder("Éléments supprimés"))
        self.assertTrue(actions.is_sent_folder("Éléments envoyés"))
        self.assertTrue(actions.is_draft_folder("Brouillon"))
        self.assertIn("courrier indésirable", imap_client._SPAM_DISCOVERY_SEGMENTS)
        self.assertIn("Messages envoyés", sent_watch._FALLBACK_SENT_FOLDERS)

        # 6. Default detection_packs table includes taxonomy_fr
        packs = instance.parse_detection_packs_table({})
        self.assertIn("taxonomy_fr", packs.taxonomy_packs)

