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

            feedback = root / 'TEST-reputation.jsonl'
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


if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
