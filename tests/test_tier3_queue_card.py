import importlib.util
from pathlib import Path
import unittest
from unittest.mock import MagicMock,patch

class QueueCardTests(unittest.TestCase):
    def test_queue_hands_exact_incident_to_minter(self):
        p=Path(__file__).resolve().parents[1]/'scripts/dokimasia-tier3-queue.py'
        spec=importlib.util.spec_from_file_location('queue_card_test',p)
        script=importlib.util.module_from_spec(spec);spec.loader.exec_module(script)
        self.assertTrue(callable(getattr(script,'_card_lines',None)))
        conn=MagicMock()
        with patch.object(script,'ledger_mode',return_value='pg'),patch('dokimasia.lane_source.open_feedback_ledger',return_value=conn),patch('dokimasia.tier3_cards.mint_question',return_value={'url':'https://example.test/t3/TEST','exp':1800000000}) as mint:
            result=script._card_lines({'mailbox':'robin@example.com','id':95})
        mint.assert_called_once_with(conn,mailbox='robin@example.com',case=95)
        self.assertIn('https://example.test/t3/TEST',result)
        self.assertIn('Bekijk onderzoek en geef je antwoord (zaak 95):', result)
        self.assertEqual(sum('https://' in line for line in result),1)
        self.assertEqual(len(result),3)
        conn.close.assert_called_once()
    def test_no_sqlite_fallback(self):
        p=Path(__file__).resolve().parents[1]/'scripts/dokimasia-tier3-queue.py'
        spec=importlib.util.spec_from_file_location('queue_card_test',p)
        script=importlib.util.module_from_spec(spec);spec.loader.exec_module(script)
        with patch.object(script,'ledger_mode',return_value='sqlite'):
            with self.assertRaises(ValueError):script._card_lines({'mailbox':'robin@example.com','id':95})
