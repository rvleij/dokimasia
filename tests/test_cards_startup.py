"""Only the initial database connection gets a bounded startup retry."""
import unittest
from unittest.mock import Mock, patch

from dokimasia import card_server as cards


class CardsStartupTests(unittest.TestCase):
    def setUp(self):
        self.connect = self.enterContext(patch.object(cards.psycopg2, 'connect'))
        self.sleep = self.enterContext(patch.object(cards.time, 'sleep'))
        self.schema = self.enterContext(patch.object(cards, 'run_schema_startup'))
        self.log = self.enterContext(patch('sys.stderr'))
        self.conn = Mock()

    def test_transient_connect_failure_then_schema_once(self):
        self.connect.side_effect = [cards.psycopg2.OperationalError('fixture'), self.conn]
        cards._apply_schema('fixture DSN')
        self.assertEqual(self.connect.call_count, 2)
        self.connect.assert_called_with('fixture DSN', connect_timeout=3)
        self.sleep.assert_called_once_with(2)
        self.schema.assert_called_once()
        self.assertIs(self.schema.call_args.args[0], self.conn)
        self.conn.close.assert_called_once()
        self.assertTrue(self.conn.autocommit)

    def test_unavailable_database_exhausts_attempts_and_remains_red(self):
        error = cards.psycopg2.OperationalError('fixture')
        self.connect.side_effect = error
        with self.assertRaises(cards.psycopg2.OperationalError) as found:
            cards._apply_schema('fixture DSN')
        self.assertIs(found.exception, error)
        self.assertEqual(self.connect.call_count, 10)
        self.assertEqual(self.sleep.call_count, 9)
        self.schema.assert_not_called()

    def test_schema_error_is_not_retried_by_startup_connection(self):
        self.connect.return_value = self.conn
        self.schema.side_effect = cards.psycopg2.OperationalError('fixture schema error')
        with self.assertRaises(cards.psycopg2.OperationalError):
            cards._apply_schema('fixture DSN')
        self.connect.assert_called_once()
        self.schema.assert_called_once()
        self.sleep.assert_not_called()
        self.conn.close.assert_called_once()

    def test_invalid_dsn_is_not_retried(self):
        self.connect.side_effect = cards.psycopg2.ProgrammingError('fixture invalid DSN')
        with self.assertRaises(cards.psycopg2.ProgrammingError):
            cards._apply_schema('fixture DSN')
        self.connect.assert_called_once()
        self.sleep.assert_not_called()
        self.schema.assert_not_called()

    def test_startup_logs_are_english(self):
        import io
        self.connect.side_effect = [cards.psycopg2.OperationalError('fixture'), self.conn]
        err = io.StringIO()
        with patch('sys.stderr', err):
            cards._apply_schema('fixture DSN')
        self.assertIn('portal: waiting for initial database connection', err.getvalue())
        self.assertNotIn('kaartserver', err.getvalue())

        fake_server = Mock()
        fake_server.serve_forever.side_effect = KeyboardInterrupt()
        out = io.StringIO()
        err = io.StringIO()
        with (
            patch.object(cards.cards, 'resolve_secret', return_value=b'k' * 32),
            patch.object(cards, 'resolve_cards_dsn', return_value='postgres://fixture'),
            patch.object(cards, '_configured_decision_access', side_effect=ValueError('bad acl')),
            patch.object(cards, 'build_server', return_value=fake_server),
            patch('sys.stdout', out),
            patch('sys.stderr', err),
        ):
            rc = cards.main(['--bind', '127.0.0.1', '--port', '8793'])
        self.assertEqual(rc, 0)
        self.assertIn('P0: invalid ACL configuration; scope disabled', err.getvalue())
        self.assertIn('portal listening on 127.0.0.1:8793', out.getvalue())
        self.assertNotIn('kaartserver', out.getvalue())
        self.assertNotIn('ongeldige', err.getvalue())

        err = io.StringIO()
        with (
            patch.object(cards.cards, 'resolve_secret', return_value=b'k' * 32),
            patch.object(cards, 'resolve_cards_dsn', return_value='postgres://fixture'),
            patch.object(cards, '_configured_decision_access', return_value=None),
            patch.object(cards, '_configured_identity_provider', return_value=None),
            patch.object(cards, 'build_server', side_effect=OSError('in use')),
            patch('sys.stderr', err),
        ):
            self.assertEqual(cards.main(['--bind', '127.0.0.1', '--port', '8793']), 2)
        self.assertIn('cannot bind port 8793 on 127.0.0.1', err.getvalue())

        err = io.StringIO()
        with (
            patch.object(cards.cards, 'resolve_secret', return_value=b'k' * 32),
            patch.object(cards, 'resolve_cards_dsn', return_value='postgres://fixture'),
            patch.object(cards, '_configured_decision_access', return_value=None),
            patch.object(cards, '_configured_identity_provider', return_value=None),
            patch.object(cards, 'build_server', side_effect=cards.psycopg2.OperationalError('denied')),
            patch('sys.stderr', err),
        ):
            self.assertEqual(cards.main(['--bind', '127.0.0.1', '--port', '8793']), 2)
        self.assertIn('portal: database unavailable for role', err.getvalue())

