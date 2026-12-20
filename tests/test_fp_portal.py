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
        }
        for language in i18n.SUPPORTED:
            for field, table in tables.items():
                with self.subTest(language=language, field=field):
                    catalog = i18n.catalog(language)
                    self.assertIn(f'diagnostics.{field}', catalog)
                    self.assertLessEqual(analysis_schema.ENUMS[field], set(catalog[table]))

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
