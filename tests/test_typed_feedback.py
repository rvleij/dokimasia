"""No-service tests for the human-feedback PG boundary and JSONL outbox."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from dokimasia import lane_source
from dokimasia.typed_feedback import CHOICES, publish
from dokimasia.feedback import valid_feedback


class TypedFeedbackUnitTests(unittest.TestCase):
    def test_lane_uses_shared_resolver_without_schema_migration(self):
        conn=Mock()
        with patch.object(lane_source,'ledger_mode',return_value='pg'), patch.object(lane_source,'resolve_dsn',return_value='TEST DSN') as resolve, patch('psycopg2.connect',return_value=conn) as connect:
            self.assertIs(lane_source.open_feedback_ledger(readonly=True),conn)
        resolve.assert_called_once_with();connect.assert_called_once_with('TEST DSN')
        conn.set_session.assert_called_once_with(readonly=True)
        conn.cursor.assert_not_called()
    def test_no_sqlite_or_missing_dsn_fallback(self):
        with patch.object(lane_source,'ledger_mode',return_value='sqlite'),patch('psycopg2.connect') as connect:
            with self.assertRaises(RuntimeError):lane_source.open_feedback_ledger()
            connect.assert_not_called()
        with patch.object(lane_source,'ledger_mode',return_value='pg'),patch.object(lane_source,'resolve_dsn',return_value=''),patch('psycopg2.connect') as connect:
            with self.assertRaises(RuntimeError):lane_source.open_feedback_ledger()
            connect.assert_not_called()
    def test_numeric_choices_stay_inside_existing_contract(self):
        for verdict,action,label in CHOICES.values():
            self.assertTrue(valid_feedback(dict(mailbox='TEST@test',sender='sender@test',escalation_id=95,dossier=label,verdict=verdict,action=action),'TEST@test'))
    def test_completed_but_unterminated_outbox_line_not_duplicated(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'rep.jsonl';payload={'feedback_id':'TEST receipt'}
            p.write_text(json.dumps(payload))
            publish(p,payload);publish(p,payload)
            self.assertEqual(p.read_text(),json.dumps(payload)+'\n')
    def test_collision_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'rep.jsonl'
            publish(p,{'feedback_id':'TEST receipt','verdict':'scam'})
            before=p.read_bytes()
            with self.assertRaises(ValueError):publish(p,{'feedback_id':'TEST receipt','verdict':'genuine'})
            self.assertEqual(p.read_bytes(),before)

if __name__=='__main__':unittest.main()
