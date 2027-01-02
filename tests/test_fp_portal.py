"""Presentation of finite authentication, invoice and domain diagnostics."""
from unittest import TestCase

from dokimasia import analysis_schema, diagnostics_pages, i18n


class FalsePositiveDiagnosticsTest(TestCase):
    def test_timeline_localizes_finite_metrics_and_ignores_unknown_values(self):
        events = [
            {'stage': 'parse', 'outcome': 'ok', 'metrics': {
                'auth_stamp': 'unmatched',
                'dkim_state': 'pass',
                'dmarc_state': 'temperror',
                'auth_requirement': 'both',
            }},
            {'stage': 'rules', 'outcome': 'ok', 'metrics': {
                'invoice_data': 'placeholder',
                'tracker_decisions': ['provider', 'private.example', {'private': 'private.example'}],
                'collision_decisions': ['reviewed_pair', 'provider'],
            }},
            {'stage': 'rules', 'outcome': 'ok', 'metrics': {'invoice_data': 'private.example'}},
        ]
        analysis = {'runs': [{'kind': 'initial', 'outcome': 'ok', 'events': events}]}
        expected = {
            'en': (
                'Authentication-Results header (no trusted match)', 'DKIM (passed)', 'DMARC (temporary error)',
                'Standard authentication check (DKIM and DMARC)', 'Invoice data (placeholder only)',
                'Tracking link checks (recognized tracking provider)', 'Domain collision checks (reviewed domain pair)',
            ),
            'nl': (
                'Authentication-Results-header (geen vertrouwde overeenkomst)', 'DKIM (geslaagd)',
                'DMARC (tijdelijke fout)', 'Standaardcontrole voor authenticatie (DKIM en DMARC)',
                'Factuurgegevens (alleen tijdelijke aanduidingen)', 'Controles van trackinglinks (bekende trackingdienst)',
                'Controles op domeinconflicten (beoordeeld domeinpaar)',
            ),
            'de': (
                'Authentication-Results-Header (keine vertrauenswürdige Übereinstimmung)', 'DKIM (bestanden)',
                'DMARC (vorübergehender Fehler)', 'Standardprüfung der Authentifizierung (DKIM und DMARC)',
                'Rechnungsdaten (nur Platzhalter)', 'Prüfungen von Tracking-Links (bekannter Tracking-Dienst)',
                'Prüfungen auf Domainkonflikte (geprüftes Domainpaar)',
            ),
        }
        for language, facts in expected.items():
            with self.subTest(language=language), i18n.use_language(language):
                page = diagnostics_pages.timeline(analysis)
                for fact in facts:
                    self.assertIn(fact, page)
                self.assertNotIn('private.example', page)

    def test_all_finite_metrics_have_translations(self):
        tables = {
            'auth_stamp': 'DIAGNOSTICS_AUTH_STAMP',
            'dkim_state': 'DIAGNOSTICS_AUTH_STATE',
            'dmarc_state': 'DIAGNOSTICS_AUTH_STATE',
            'auth_requirement': 'DIAGNOSTICS_AUTH_REQUIREMENT',
            'invoice_data': 'DIAGNOSTICS_INVOICE_DATA',
            'tracker_decisions': 'DIAGNOSTICS_DOMAIN_DECISIONS',
            'collision_decisions': 'DIAGNOSTICS_DOMAIN_DECISIONS',
            'contract_outcome': 'DIAGNOSTICS_CONTRACT_OUTCOMES',
            'opinion': 'DIAGNOSTICS_OPINIONS',
            'mailbox_effects': 'DIAGNOSTICS_MAILBOX_EFFECTS',
        }
        for language in i18n.SUPPORTED:
            for field, table in tables.items():
                with self.subTest(language=language, field=field):
                    catalog = i18n.catalog(language)
                    self.assertIn(f'diagnostics.{field}', catalog)
                    self.assertLessEqual(analysis_schema.ENUMS[field], set(catalog[table]))
            catalog = i18n.catalog(language)
            self.assertLessEqual(
                analysis_schema.ENUMS['blocked_reasons'],
                set(catalog['LOWERING_BLOCKERS']) | set(catalog['CONTRACT_REASONS'])
                | set(catalog['DIAGNOSTICS_EXTRA_BLOCKERS']),
            )

    def test_statistics_warns_for_each_affected_mailbox_and_escapes_labels(self):
        data = {
            'days': 7,
            'auth_warnings': [
                {'label': 'A <Team>', 'unmatched': 17, 'total': 21},
                {'label': 'B & Co', 'unmatched': 9, 'total': 10},
            ],
        }
        for language in i18n.SUPPORTED:
            with self.subTest(language=language), i18n.use_language(language):
                page = diagnostics_pages.statistics(data)
                self.assertIn(i18n.t('diagnostics.stats.auth_warning_heading'), page)
                self.assertIn('[imap].authserv_id', page)
                self.assertIn('A &lt;Team&gt;', page)
                self.assertIn('B &amp; Co', page)
                self.assertNotIn('<Team>', page)
                self.assertIn('17', page)
                self.assertIn('21', page)
                self.assertNotIn('[imap].authserv_id', diagnostics_pages.statistics({'days': 7}))

    def test_contract_verdict_blockers_routes_and_mailbox_effects_are_independent(self):
        events = [
            {'stage': 'evidence_contract', 'outcome': 'ok', 'metrics': {
                'verdict': 'safe',
                'contract_outcome': 'keep_human',
                'contract_reason': 'no_deterministic_lowering_contract',
                'blocked_reason': 'external_payment_link',
                'blocked_reasons': ['external_payment_link', 'payment_requested', 'private.example',
                                    {'private': 'private.example'}, 'payment_requested'],
                'evidence_routes': ['sent_unavailable', 'ai_lowering_evaluated',
                                    'iban_website_unnecessary', 'private.example'],
            }},
            {'stage': 'mailbox_action', 'outcome': 'ok', 'metrics': {
                'mailbox_effects': ['warning_held', 'human_flag_preserved', 'checked_disabled', 'private.example'],
            }},
        ]
        analysis = {'runs': [{'kind': 'investigation', 'outcome': 'review', 'events': events}]}
        with i18n.use_language('en'):
            page = diagnostics_pages.timeline(analysis)
        self.assertIn('Model verdict (Safe)', page)
        self.assertIn('Policy outcome (manual review required)', page)
        self.assertIn('Primary blocker (An external payment link needs verification.)', page)
        self.assertIn('Additional blockers (The message requests payment.)', page)
        self.assertEqual(page.count('An external payment link needs verification.'), 1)
        self.assertIn('Sent-mail corroboration (evidence unavailable)', page)
        self.assertIn('second-opinion clearance check (checked without sufficient evidence)', page)
        self.assertNotIn('IBAN on the sender’s website', page)
        self.assertIn('Mailbox effects (initial alert held pending investigation, existing flag preserved as a user flag, '
                      'Checked marker disabled)', page)
        self.assertNotIn('private.example', page)

    def test_verified_evidence_displays_without_optional_routes(self):
        events = [
            {'stage': 'evidence_contract', 'outcome': 'ok', 'metrics': {
                'verdict': 'safe',
                'contract_outcome': 'soft_clear',
                'evidence_routes': ['sent_unavailable', 'org_baseline_success', 'ai_lowering_unnecessary'],
            }},
            {'stage': 'mailbox_action', 'outcome': 'applied', 'metrics': {
                'mailbox_effects': ['warning_removed', 'checked_applied'],
            }},
        ]
        with i18n.use_language('de'):
            page = diagnostics_pages.timeline({'runs': [{'kind': 'investigation', 'outcome': 'safe',
                                                          'events': events}]})
        self.assertIn('Ergebnis der Richtlinienprüfung (leichte Warnung darf entfernt werden)', page)
        self.assertIn('bisherige Korrespondenz mit der Organisation (ausreichende Belege)', page)
        self.assertNotIn('Bestätigung aus gesendeten Nachrichten', page)
        self.assertIn('Auswirkungen im Postfach (Dokimasia-Warnmarkierung entfernt, Geprüft-Markierung vorhanden)', page)

    def test_historical_blocker_and_action_reason_are_preserved(self):
        events = [
            {'stage': 'lowering', 'outcome': 'blocked', 'metrics': {'blocker': 'hard_signal'}},
            {'stage': 'action', 'outcome': 'skipped', 'metrics': {'action_reason': 'preserved_existing_flag'}},
            {'stage': 'second_opinion', 'outcome': 'ok', 'metrics': {'opinion': 'legitiem'}},
        ]
        with i18n.use_language('nl'):
            page = diagnostics_pages.timeline({'runs': [{'kind': 'initial', 'outcome': 'review', 'events': events}]})
        self.assertIn('Een zwaarwegend risicosignaal verhindert automatische vrijgave.', page)
        self.assertIn('Bestaande markering behouden', page)
        self.assertIn('Tweede modeloordeel (legitiem)', page)
        self.assertNotIn('Overige blokkades', page)
        self.assertNotIn('Gevolgen voor het postvak', page)

    def test_multiple_stage2_blockers_remain_visible_in_diagnostics_across_langs(self):
        events = [
            {'stage': 'evidence_contract', 'outcome': 'ok', 'metrics': {
                'verdict': 'safe',
                'contract_outcome': 'keep_human',
                'contract_reason': 'no_deterministic_lowering_contract',
                'blocked_reason': 'brand_mismatch_risk',
                'blocked_reasons': ['brand_mismatch_risk', 'unverified_auth_payment', 'external_payment_link'],
            }},
        ]
        analysis = {'runs': [{'kind': 'investigation', 'outcome': 'review', 'events': events}]}
        for lang in i18n.SUPPORTED:
            with self.subTest(language=lang), i18n.use_language(lang):
                page = diagnostics_pages.timeline(analysis)
                cat = i18n.catalog(lang)
                self.assertIn(cat['DIAGNOSTICS_EXTRA_BLOCKERS']['brand_mismatch_risk'], page)
                self.assertIn(cat['DIAGNOSTICS_EXTRA_BLOCKERS']['unverified_auth_payment'], page)
                self.assertIn(cat['LOWERING_BLOCKERS']['external_payment_link'], page)
                self.assertEqual(page.count(cat['DIAGNOSTICS_EXTRA_BLOCKERS']['brand_mismatch_risk']), 1)
