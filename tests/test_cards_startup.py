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
