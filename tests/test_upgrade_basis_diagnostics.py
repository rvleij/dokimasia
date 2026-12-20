"""Show the rationale for investigator recommendations in the analysis timeline."""
from unittest import TestCase

from dokimasia import analysis_schema, decision_history, diagnostics_pages, i18n


def _analysis(basis, *, before=1, action='flag_only'):
    run = {
        'kind': 'investigation',
        'outcome': 'phishing',
        'trace': [],
        'events': [
            {'stage': 'evidence_contract', 'outcome': 'ok', 'metrics': analysis_schema.metrics({
                'contract_outcome': 'upgrade', 'contract_reason': 'investigator_upgrade',
                'verdict': 'phishing', 'upgrade_basis': basis,
            })},
        ],
    }
    decision_history.append_trace(run, {
        'stage': 'decision_transition', 'seq': 2, 'outcome': 'ok',
        'metrics': {
            'name': 'investigator_decision', 'reason': 'investigator_upgrade', 'purpose': 'recheck',
            'before': before, 'after': 3, 'action': action, 'upgrade_basis': basis,
        },
    })
    return {'runs': [run], 'summary': decision_history.summarize([run])}


class UpgradeBasisDiagnosticsTest(TestCase):
    def test_upgrade_basis_appears_in_summary_decision_trace_and_contract_event(self):
        labels = {
            'en': 'Basis for increase (raise from Safe or Review to Phishing without independent corroboration '
                  'and request a red flag only)',
            'nl': 'Reden voor opschaling (zonder onafhankelijk bewijs opschalen van Veilig of Beoordeling '
                  'naar Phishing en alleen een rode markering aanvragen)',
            'de': 'Grund für die Hochstufung (ohne unabhängige Belege von Sicher oder Prüfung auf Phishing '
                  'hochstufen und nur eine rote Markierung anfordern)',
        }
        for language, label in labels.items():
            with self.subTest(language=language), i18n.use_language(language):
                summary, details = diagnostics_pages.timeline(_analysis('uncorroborated')).split(
                    '<ol class="diagnostics-runs">'
                )
                self.assertIn(label, summary)
                self.assertEqual(details.count(label), 2)

    def test_catalogs_cover_the_finite_vocabulary(self):
        for language in i18n.SUPPORTED:
            with self.subTest(language=language):
                labels = i18n.catalog(language)['DIAGNOSTICS_UPGRADE_BASES']
                self.assertEqual(set(labels), analysis_schema.ENUMS['upgrade_basis'])
                self.assertEqual(len(set(labels.values())), len(labels))

    def test_quarantine_request_is_shown_as_a_proposal(self):
        with i18n.use_language('en'):
            page = diagnostics_pages.timeline(_analysis('prior_suspicious', before=2, action='move_review'))
        self.assertIn('raise from Suspicious to Phishing and request quarantine', page)
        self.assertIn('Proposed action (move for review)', page)
        self.assertNotIn('Mailbox effects', page)

    def test_missing_and_unknown_upgrade_bases_are_omitted(self):
        for basis in (None, 'private.example'):
            with self.subTest(basis=basis), i18n.use_language('en'):
                page = diagnostics_pages.timeline(_analysis(basis))
                self.assertNotIn('private.example', page)
                self.assertNotIn('Basis for increase', page)
                self.assertIn('The investigator recommended raising the risk level.', page)
