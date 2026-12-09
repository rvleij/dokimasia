"""Socket-only fixture helpers for current PG dossier input and restricted publication."""
from contextlib import closing, contextmanager, redirect_stdout

import io
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import patch

from dokimasia import research_ready
from tests import test_decisions_pg as pg


@contextmanager
def ledger(test):
    if not pg.SOCKET:
        raise RuntimeError('expected disposable PG socket for the contract dossier fixture')
    fixture = pg.DecisionFixture()
    fixture.setUpClass()
    try:
        fixture.install_review()
        fixture.query("UPDATE decision_rollout SET phase='active',cutover_at=to_timestamp(100)")
        fixture.query('TRUNCATE escalations RESTART IDENTITY CASCADE')
        yield fixture
    finally:
        fixture.tearDownClass()


def cli(module, dsn, *, watermark=110, report=False):
    out = io.StringIO()
    argv = [module.__file__, '--local-input'] + (['--report'] if report else [])
    with patch.object(sys, 'argv', argv), patch.dict(os.environ, {
        'DOKIMASIA_LEDGER':'pg', 'DOKIMASIA_DSN':dsn, 'DOKIMASIA_ALERTS_AFTER':str(watermark),
        'DOKIMASIA_BASELINE':'off',
    }), redirect_stdout(out):
        rc = module.main()
    return rc, out.getvalue()


def publish(test, payload):
    original = research_ready.psycopg2.connect

    def connect(dsn, **kwargs):
        test.assertEqual(dsn, 'TEST-contract-role')
        conn = original(host=pg.SOCKET, dbname='decisions_test', user='postgres', **kwargs)
        with conn, conn.cursor() as cur:
            cur.execute('SET ROLE dokimasia_research_ready')
        return conn

    stream = SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode()))
    with patch.dict(os.environ, {'DOKIMASIA_RESEARCH_READY_DSN':'TEST-contract-role'}), \
         patch.object(research_ready.psycopg2, 'connect', side_effect=connect), \
         patch.object(sys, 'stdin', stream), redirect_stdout(io.StringIO()):
        return research_ready.main()
