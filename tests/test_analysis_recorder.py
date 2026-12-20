"""Offline diagnostic contract, configuration and scheduler checks."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dokimasia import attachment_channel, cluster_status, instance, ops, telemetry


class RecorderTests(unittest.TestCase):
    def test_strict_settings_and_scoped_health(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            config = root / 'instance.toml'
            base = '[mailboxes.primary]\naddress="box@example.org"\nconfig="one.toml"\n'
            config.write_text(base)
            self.assertEqual(instance.load_instance(config).telemetry, instance.TelemetryCfg(True, 30))
            for bad in ('retention_days=0', 'retention_days=366', 'retention_days=true',
                        'enabled=1', 'raw=true'):
                config.write_text(base + '[telemetry]\n' + bad)
                with self.assertRaises(ValueError):
                    instance.load_instance(config)
            config.write_text(base + '[telemetry]\nenabled=false\nretention_days=7')
            (root/'one.toml').write_text(f'[db]\nhealth_path="{root}/one.health"')
            (root/'one.health').write_text('{"telemetry_dropped":4,"last_error":"PRIVATE"}')
            jobs = {'jobs': [{'name': 'telemetry-cleanup', 'success_at': 123}]}
            with patch.dict('os.environ', DOKIMASIA_INSTANCE_CONFIG=str(config)):
                self.assertEqual(cluster_status._telemetry_health(['primary'], jobs, root),
                                 dict(enabled=False, retention_days=7, dropped=4, last_cleanup=123))
                self.assertIsNone(cluster_status._telemetry_health([], jobs, root)['dropped'])

    def test_bad_metadata_cannot_escape_or_abort_a_stage(self):
        with telemetry.capture() as items, telemetry.run(None, '', None, 1):
            with telemetry.span('PRIVATE') as step:
                step.finish('PRIVATE', sender='PRIVATE', tokens_in=True, size_bytes=-1,
                            strategy='PRIVATE', ocr_langs='PRIVATE', gates=['PRIVATE', 'phase1_review'])
            attachment_channel.telemetry_callback.get()('attachment', 'ok', 0,
                                                       kind='pdf', filename='PRIVATE')
        self.assertNotIn('PRIVATE', json.dumps(items))
        self.assertEqual(items[0]['metrics'], {'ocr_langs': 'other', 'gates': ['other', 'phase1_review']})
        self.assertEqual(items[1]['metrics'], {'kind': 'pdf'})
        self.assertIsNone(attachment_channel.telemetry_callback.get())

    def test_bounded_and_nested_runs(self):
        with telemetry.capture(), telemetry.run(None, '', None, 1) as outer:
            with telemetry.run(None, '', None, 2) as inner:
                telemetry.event('fetch', 'ok', 0)
            for _ in range(telemetry.MAX_EVENTS + 2):
                telemetry.event('verdict', 'ok', 0)
        self.assertTrue(outer.partial)
        self.assertEqual(len(outer.events), telemetry.MAX_EVENTS)
        self.assertEqual(len(inner.events), 1)
        self.assertFalse(inner.partial)

    def test_second_page_timeout_keeps_first_failure(self):
        pages = [dict(page_no=n, render_ms=3, ocr_ms=4, outcome=reason, ocr_chars=0)
                 for n, reason in enumerate(('render_err', 'timeout'), 1)]
        with telemetry.capture() as events:
            attachment_channel.report_attachment(1, 'pdf', 'timeout', 20, diagnostics={'pages': pages})
        self.assertEqual(events[0]['metrics']['ocr_fail_reason'], 'render_err')
        self.assertIs(events[0]['metrics']['ocr_timed_out'], True)

    def test_cleanup_error_excludes_database_context(self):
        with patch.object(telemetry, '_purge', side_effect=ValueError('PRIVATE')), patch('builtins.print') as output:
            self.assertEqual(telemetry.main(), 1)
        output.assert_called_once_with('telemetry_cleanup_failed', flush=True)

    def test_relation_state_changes_and_hourly_digest(self):
        state = {}
        def quiet(status, now, prev=0, rc=0):
            return ops._quiet_relation(state, json.dumps({'status': status}), prev, rc, now)
        self.assertFalse(quiet('disabled', 5000, None))
        self.assertTrue(quiet('disabled', 5300))
        self.assertFalse(quiet('disabled', 8600))
        self.assertFalse(quiet('pending', 8900))
        self.assertFalse(quiet('pending', 9200, rc=1))
        self.assertFalse(quiet('pending', 9500, prev=1))
