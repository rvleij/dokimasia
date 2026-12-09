"""Offline card -> tier-3 dossier -> feedback ingest -> repeat-card lifecycle.

Real SQLite ledger and production functions; only config and mail fetch are fakes.
No model/Matrix/IMAP connection and no production state is used.
"""
import contextlib
import dataclasses
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))

from dokimasia import cards
from tests._fake_store import Store
from gap_fixtures import config
from test_cards import SQLITE_DDL, TEST_SECRET

MAILBOX = 'robin@example.com'
MID = '<TEST-card-lifecycle-ExactCase@example.invalid>'
SENDER = 'TEST-sender@example.invalid'


class CardIncidentLifecycle(unittest.TestCase):
    def test_click_dossier_feedback_and_fresh_click_stays_one_incident(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            store = Store(str(root / 'ledger.db'))
            self.addCleanup(store.close)
            store.mailbox = MAILBOX
            store.db.executescript(SQLITE_DDL.split('CREATE TABLE contact')[0].replace(
                'CREATE TABLE ledger_novelty_ok', 'CREATE TABLE IF NOT EXISTS ledger_novelty_ok'))
            def click():
                token = cards.mint('investigate', mailbox=MAILBOX, addr=SENDER,
                                   mid=MID, secret=TEST_SECRET)
                return cards.apply(cards.verify(token, secret=TEST_SECRET), store)
            def rows():
                return [dict(r) for r in store.db.execute('SELECT * FROM escalations')]
            self.assertEqual(click(), 'queued')
            self.assertEqual(len(rows()), 1)
            self.assertEqual(rows()[0]['message_id'], MID)
            self.assertEqual(rows()[0]['status'], 'queued')
            incident_id = rows()[0]['id']
            # Different signed nonce while still queued must not create another row.
            self.assertEqual(click(), 'queued')
            self.assertEqual(len(rows()), 1)

            script = pathlib.Path(__file__).resolve().parents[1] / 'scripts/dokimasia-tier3-queue.py'
            spec = importlib.util.spec_from_file_location('card_lifecycle_queue', script)
            assert spec is not None and spec.loader is not None
            queue = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(queue)
            feedback = root / 'TEST-reputation.jsonl'
            cfg = config(MAILBOX)
            cfg = dataclasses.replace(cfg, imap=dataclasses.replace(cfg.imap, db_path=str(root / 'ledger.db')),
                                      escalation=dataclasses.replace(cfg.escalation, reputation_path=str(feedback)))
            def run_queue():
                out = io.StringIO()
                queued = [dict(r) for r in store.db.execute(
                    "SELECT * FROM escalations WHERE status='queued' AND mailbox=? ORDER BY id",
                    (MAILBOX,)).fetchall()]
                with patch.object(queue, 'read_queue', return_value=queued), \
                     patch.object(queue, 'alerts_after', return_value=0.0), \
                     patch.object(queue, '_card_lines', return_value=[]), \
                     patch.object(queue, 'load_config', return_value=cfg), \
                     patch.object(queue, 'baseline_enabled', return_value=False), \
                     patch.object(queue, '_save_message', return_value='TEST-fixture.eml') as fetch, \
                     contextlib.redirect_stdout(out):
                    self.assertEqual(queue._run_queue('pg', False), 0)
                return out.getvalue(), fetch
            text, fetch = run_queue()
            self.assertIn(f'id {incident_id}', text)
            self.assertIn(f'message-id: {MID}', text)
            fetch.assert_called_once()
            self.assertEqual(fetch.call_args.args[1], MID)
            # Simulated worker output, intentionally Message-ID-only: proves the
            # missing message_id bug would prevent real daemon feedback ingestion.
            feedback.write_text(json.dumps(dict(mailbox=MAILBOX, sender=SENDER,
                message_id=MID, verdict='genuine', action='review',
                dossier='TEST/dossier.md')) + '\n')
            self.assertEqual(store.ingest_reputation(str(feedback)), 1)
            self.assertEqual(store.ingest_reputation(str(feedback)), 0)
            self.assertEqual(rows()[0]['status'], 'investigated')
            self.assertEqual(rows()[0]['dossier'], 'TEST/dossier.md')
            self.assertEqual(click(), 'queued')
            self.assertEqual(len(rows()), 1)
            self.assertEqual(rows()[0]['id'], incident_id)
            self.assertEqual(rows()[0]['status'], 'investigated')
            self.assertEqual(store.db.execute('SELECT count(*) FROM card_action WHERE result="queued"').fetchone()[0], 3)
            text, fetch = run_queue()
            self.assertEqual(text.strip(), 'QUEUE: leeg')
            fetch.assert_not_called()


if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
