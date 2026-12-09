"""Offline folder coverage acceptance: fake IMAP, writer, database and clock."""
import contextlib
import datetime as dt
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from tests import test_baseline_update as f
from dokimasia import healthcheck as hc

NOW = dt.datetime.now(dt.timezone.utc)

class Cursor:
    def execute(self, sql, *args): self.sql = sql
    def fetchone(self):
        if 'max(updated_at)' in self.sql: return (NOW,)
        if 'max(first_seen)' in self.sql: return ('2026-11-16',)
        return (94,)
    def fetchall(self): return self.rows
    def __enter__(self): return self
    def __exit__(self, *args): pass

class Connection:
    def __init__(self, rows): self.c = Cursor(); self.c.rows = rows
    def cursor(self): return self.c

class CoverageTest(unittest.TestCase):
    def test_excluded_frozen_folder_not_a_health_requirement(self):
        conn = Connection([(f.ROBIN,'INBOX',NOW,3),
                           (f.ROBIN,'VVE',NOW-dt.timedelta(hours=5),94)])
        ok, line = hc.check_baseline(conn)
        self.assertTrue(ok, line)
        self.assertNotIn('folder_coverage=', line)

    def test_vve_explicit_operator_exception(self):
        from dokimasia.folder_scope import judgement_scope
        scope = judgement_scope('VVE')
        self.assertEqual(scope['judgement'], 'excluded')
        self.assertIn('operator-approved INBOX-only', scope['reason'])
        self.assertIn('NOT judgement', scope['reason'])

    def test_no_folder_inventory_query(self):
        conn = Connection([])
        conn.c.fetchall = lambda: self.fail('folder inventory must not be queried')
        self.assertTrue(hc.check_baseline(conn)[0])

    def test_all_selectable_folders_in_hourly_flow(self):
        folders = f.update_folders()
        folders['VVE'] = f.FakeFolder('VVE',123,{91:(f.msg_47(),900)})
        writer = f.UpdateWriter()
        args = SimpleNamespace(imap_host='fake.invalid', imap_port=993, imap_domain='invalid',
            months=12, rate=0, batch_size=100, folder_cap=500, date_floor_days=7)
        # Isolate enumeration + real header-only ingestion; scoped SQL rebuild is covered separately.
        rb = dict(pairs=0, updated=0, inserted=0, deleted=0)
        output = io.StringIO()
        with patch.object(f.UPDATE,'resolve_imap_key',return_value=('TEST','fixture')), \
             patch.object(f.UPDATE,'ImapSource',return_value=f.UpdateSource(folders)), \
             patch.object(f.UPDATE,'rebuild_derived_scoped',return_value=rb), \
             contextlib.redirect_stdout(output):
            f.UPDATE.update_mailbox(args,f.ROBIN,writer,{},set(),True,f.TODAY)
        self.assertNotIn((f.ROBIN,'Junk'),writer.cursors)
        self.assertNotIn((f.ROBIN,'Trash'),writer.cursors)
        self.assertNotIn('folder_scope=', output.getvalue())
        classes = {cls for mid,cls in writer.copies.values()}
        self.assertNotIn('junk',classes)

    def test_junk_trash_never_relationship(self):
        from baseline_harvest import contact_deltas, resolve_message, parse_headers
        for name in ('Junk','Trash'):
            m = resolve_message({'uid':5,'size':100},parse_headers(f.msg_47()), f.ROBIN,name,123,direction='i')
            rows = contact_deltas([m],{})
            self.assertTrue(rows)
            for row in rows.values():
                self.assertEqual(row['in_n'],0)
                self.assertEqual(row['out_n'],0)
                self.assertGreater(row['in_junk']+row['in_trash'],0)

    def test_new_empty_folder_anchored_without_fake_uid_progress(self):
        src = f.UpdateSource({'Empty': f.FakeFolder('Empty',123,{})})
        writer = f.UpdateWriter()
        stats = f.run_folder(src,writer,'Empty')
        self.assertEqual(writer.cursors[(f.ROBIN,'Empty')],(123,0))
        self.assertEqual(stats['heartbeat'],1)
        again = f.run_folder(src,writer,'Empty')
        self.assertEqual(again['date_floor'],1)
        self.assertEqual(writer.cursors[(f.ROBIN,'Empty')],(123,0))

    def test_all_folder_names_have_explicit_scope(self):
        from dokimasia.folder_scope import judgement_scope
        rows = [judgement_scope(n) for n in ('INBOX','AI Reviewed','VVE','Junk','Trash','Sent')]
        self.assertEqual(rows[0]['judgement'],'included')
        self.assertTrue(all(r['judgement']=='excluded' and r['reason'] for r in rows[1:]))

    def test_zero_cursor_uses_legal_range_and_includes_first_uid(self):
        class StrictConn(f.UpdateConn):
            def uid(self, command, *args):
                if command == 'SEARCH' and args[1] == 'UID':
                    low = int(str(args[-1]).split(':')[0])
                    assert low > 0, 'IMAP rejects UID zero'
                    self.search_criteria.append(('UID', str(args[-1])))
                    return ('OK',[b' '.join(str(u).encode() for u in sorted(self.selected.items) if u>=low)])
                return super().uid(command,*args)
        folders = {'Empty':f.FakeFolder('Empty',123,{1:(f.msg_47(),900)})}
        src = f.UpdateSource(folders,conn_factory=lambda:StrictConn(folders,window=f.TODAY))
        writer = f.UpdateWriter()
        stats = f.run_folder(src,writer,'Empty',cursor=(123,0))
        self.assertEqual(stats['copies'],1)
        self.assertEqual(writer.cursors[(f.ROBIN,'Empty')],(123,1))

    def test_no_transport_commands_added(self):
        import inspect
        text = inspect.getsource(f.UPDATE.update_folder)
        for forbidden in ('copy_to(', 'add_flag(', 'expunge(', 'move('):
            self.assertNotIn(forbidden,text)

    def test_zero_cursor_does_not_unlock_historical_backlog(self):
        src = f.UpdateSource({'Archive':f.FakeFolder('Archive',123,{})})
        src.search_uid_after = lambda *a: self.fail('UID zero unlocks historical backlog')
        writer=f.UpdateWriter()
        stats=f.run_folder(src,writer,'Archive',cursor=(123,0))
        self.assertEqual(stats['candidates'],0)
        self.assertEqual(stats['date_floor'],1)
        self.assertEqual(writer.cursors[(f.ROBIN,'Archive')],(123,0))

    def test_aggregate_ingest_failure_has_host_owner(self):
        from unittest.mock import MagicMock
        conn=MagicMock()
        with patch('psycopg2.connect',return_value=conn):
            f.UPDATE.pg_ingest_alert('TEST DSN','TEST failure')
        sql,params=conn.cursor.return_value.__enter__.return_value.execute.call_args.args
        self.assertIn('text, mailbox',sql)
        self.assertEqual(params,('TEST failure','robin@example.com'))

if __name__ == '__main__': unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
