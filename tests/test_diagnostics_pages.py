"""Portal diagnostics presentation and clipboard content security policy."""
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
from html.parser import HTMLParser
import unittest

from dokimasia import analysis_schema, decision_pages, diagnostics_pages, i18n, portal_pages, trace_schema
from tests.instance_fixture import module_hooks

setUpModule, tearDownModule = module_hooks()


class _PageScripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        if tag == 'script':
            self.scripts.append('')
            self.in_script = True

    def handle_data(self, data):
        if self.in_script:
            self.scripts[-1] += data

    def handle_endtag(self, tag):
        if tag == 'script':
            self.in_script = False


def _analysis():
    return {
        'ref': 'M-123',
        'partial': True,
        'report': '## Dokimasia diagnostics\n\nMarkdown & <example>',
        'runs': [{
            'kind': 'initial',
            'trigger': 'live',
            'outcome': 'review',
            'duration_ms': 16,
            'offset_ms': 0,
            'events': [
                {'stage': 'ocr_page', 'outcome': 'timeout', 'duration_ms': 0, 'offset_ms': 4,
                 'metrics': {'page_no': 2, 'ocr_fail_reason': 'timeout'}},
                {'stage': 'lowering', 'outcome': 'blocked', 'duration_ms': None, 'offset_ms': None,
                 'metrics': {'blocker': 'hard_signal', 'gates': ['phase1_review']}},
            ],
        }],
    }


class DiagnosticsPagesTest(unittest.TestCase):
    def test_mail_timeline_is_collapsed_localized_and_copyable(self):
        row = dict(mailbox='robin@example.com', first_seen=1796810000, analysis=_analysis())
        with i18n.use_language('de'):
            page = portal_pages.mail_detail(row, ['robin'], '', is_operator=True)
            self.assertIn('Zeitverlauf der Nachrichtenanalyse', page)
            self.assertIn('Zeitüberschreitung', page)
            self.assertIn('0 ms Dauer', page)
            self.assertIn('Zeitmessung nicht verfügbar', page)
            self.assertIn(i18n.lookup('LOWERING_BLOCKERS', 'hard_signal'), page)
        self.assertIn('<details class="audit-drawer" id="message-analysis-timeline">', page)
        self.assertIn('case=M-123#case-report', page)
        self.assertIn('Markdown &amp; &lt;example&gt;', page)
        self.assertIn('<textarea id="diagnostics-report" readonly', page)
        parser = _PageScripts()
        parser.feed(page)
        parser.close()
        self.assertEqual(parser.scripts, [diagnostics_pages.COPY_SCRIPT])
        inline = parser.scripts[0]
        script_hash = 'sha256-' + b64encode(sha256(inline.encode()).digest()).decode()
        self.assertEqual(script_hash, diagnostics_pages.COPY_SCRIPT_HASH)
        self.assertNotIn('case=M-123#case-report', portal_pages.mail_detail(row, ['robin'], ''))

    def test_only_mail_decisions_show_the_timeline(self):
        decision = dict(
            id=5, kind='mail', mailbox='robin@example.com', status='open', source_version=1,
            subject='Synthetic subject', expired=False, source_current=True,
            deadline=datetime.now(timezone.utc), analysis=_analysis(),
        )
        self.assertIn('data-copy-report=', decision_pages.detail(decision, may_answer=False))
        decision['kind'] = 'research'
        self.assertNotIn('id="message-analysis-timeline"', decision_pages.detail(decision, may_answer=False))

    def test_legacy_mail_shows_timing_unavailable_without_copy_script(self):
        row = dict(mailbox='robin@example.com', first_seen=1796810000)
        page = portal_pages.mail_detail(row, ['robin'], '')
        self.assertIn('No analysis timing was recorded', page)
        self.assertNotIn('data-copy-report=', page)
        self.assertNotIn('<script>', page)

    def test_summary_and_expandable_runs_use_the_recorded_explanation(self):
        analysis = _analysis()
        analysis['summary'] = {
            'assessment': {'after': 2, 'reason': 'rule_floor', 'action': 'flag_only', 'confidence': 0.9367},
            'first_warning': {'after': 1, 'reason': 'dmarc_fail'},
            'rule_floor': {'after': 2, 'reason': 'payment_iban_changed'},
            'review_selection': {'reason': 'no_gate_matched', 'queued': False},
        }
        analysis['runs'][0].update(number=1, coverage='legacy')
        analysis['runs'].append({
            'number': 2, 'cause': 1, 'kind': 'investigation', 'trigger': 'retry', 'attempt': 2,
            'coverage': 'partial', 'version': '2026.1.12', 'outcome': 'error',
            'revision_changes': [{'field': 'version', 'previous': 1}],
            'trace': [
                {'seq': 2, 'stage': 'check', 'outcome': 'insufficient_evidence',
                 'metrics': {'name': 'payment_anchor', 'reason': 'baseline_missing', 'baseline': 'absent'}},
                {'seq': 3, 'stage': 'check', 'outcome': 'no_match',
                 'metrics': {'name': 'payment_anchor', 'reason': 'comparison_matched', 'baseline': 'matched'}},
                {'seq': 4, 'stage': 'check', 'outcome': 'skipped',
                 'metrics': {'name': 'payment_anchor', 'reason': 'input_unavailable'}},
                {'seq': 5, 'stage': 'check', 'outcome': 'triggered',
                 'metrics': {'name': 'investigator_upgrade', 'confidence': 0.9367, 'threshold': 0.88,
                             'comparison': 'ge', 'met': True}},
                {'seq': 6, 'stage': 'decision_context', 'outcome': 'ok',
                 'metrics': {'schema': 1, 'model': 'gpt-4o-mini-2024-07-18', 'role': 'investigator',
                             'unknown': 'private-sentinel', 'pack_revision': 'private-sentinel'}},
            ],
        })
        with i18n.use_language('de'):
            page = diagnostics_pages.timeline(analysis)
        digest, details = page.split('<ol class="diagnostics-runs">')
        self.assertIn('Warum dieses Urteil?', digest)
        self.assertIn('Erste Bewertung — Verdächtig', digest)
        self.assertIn('Erste Warnung — Prüfung', digest)
        self.assertIn('DMARC-Fehler', digest)
        self.assertIn('Es wurde keine automatische Prüfung eingeplant', digest)
        self.assertIn('<li><details><summary><strong>Durchlauf 2', details)
        self.assertNotIn('<details open', page)
        self.assertIn('Folgt auf Durchlauf 1.', details)
        self.assertIn('Versuch 2', details)
        self.assertIn('älteren Durchlauf nicht verfügbar', details)
        self.assertIn('nur teilweise verfügbar', details)
        self.assertIn('Softwareversion 2026.1.12', details)
        self.assertIn('Erfasste Versionen geändert</summary>', details)
        self.assertIn('Softwareversion seit Durchlauf 1 geändert', details)
        self.assertIn('Schwellenwert 0.88', details)
        self.assertIn('Konfidenz 0.9367', details)
        self.assertIn('Modellversion gpt-4o-mini-2024-07-18', details)
        self.assertLess(details.index('Keine Vergleichsbasis verfügbar'),
                        details.index('Der Abgleich stimmte'))
        self.assertLess(details.index('Der Abgleich stimmte'), details.index('Übersprungen'))
        self.assertNotIn('private-sentinel', page)

    def test_schema_codes_have_labels_in_each_portal_language(self):
        for language in i18n.SUPPORTED:
            for name in ('KINDS', 'TRIGGERS', 'STAGES', 'OUTCOMES'):
                table = 'RUNS' if name == 'KINDS' else name
                with self.subTest(language=language, codes=name):
                    self.assertLessEqual(getattr(analysis_schema, name),
                                         set(i18n.catalog(language)[f'DIAGNOSTICS_{table}']))
            with self.subTest(language=language, codes='trace'):
                catalog = i18n.catalog(language)
                checks = catalog['DIAGNOSTICS_CHECKS'].keys() | catalog['SIGNAL_LABELS'].keys()
                reasons = (checks | catalog['DIAGNOSTICS_REASONS'].keys()
                           | catalog['CONTRACT_REASONS'].keys() | catalog['LOWERING_BLOCKERS'].keys())
                self.assertLessEqual(trace_schema.CHECKS | trace_schema.TRANSITIONS, checks)
                self.assertLessEqual(trace_schema.REASONS | analysis_schema.ENUMS['gates'], reasons)

    def test_stats_and_status_reports_display_local_health_and_timing(self):
        with i18n.use_language('nl'):
            stats = diagnostics_pages.statistics({
                'days': 5, 'attempts': 8, 'successful': 4, 'failures': 4, 'timeouts': 2,
                'rechecks': 1, 'retries': 1,
                'unsupported': {'audio_video': 1}, 'timings': {'lock_wait': {'p50': 0, 'p95': 20}},
            })
            status = portal_pages.status_dashboard({
                'telemetry': {'enabled': True, 'retention_days': 7, 'dropped': 0, 'last_cleanup': 1796810000}
            }, ['robin'])
        self.assertIn('afgelopen 5 dagen', stats)
        self.assertIn('Audio of video', stats)
        self.assertIn('<td>0</td><td>20</td>', stats)
        self.assertIn('7 dagen', status)
        self.assertIn('<dd>0</dd>', status)

    def test_version_accepts_three_and_four_part_hotfix_versions(self):
        for valid in ('2026.12.19', 'v2026.12.19', '2026.12.19.1', 'v2026.12.19.1', '2026.12.19.12'):
            with self.subTest(valid=valid):
                self.assertEqual(analysis_schema.version(valid), valid)
        for invalid in (
            '', '   ', 'unknown', '2026.12', 'v2026.12',
            '2026.12.19.1.2', 'v2026.12.19.1.2', '2026.12.19-rc1',
            'vv2026.12.19', '2026.12.19.1; DROP TABLE x', None, 2026,
        ):
            with self.subTest(invalid=invalid):
                self.assertEqual(analysis_schema.version(invalid), 'unknown')


if __name__ == '__main__':
    unittest.main()
