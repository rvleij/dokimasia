"""Offline tick regressions: user/rspamd cleanup is not disappearance."""
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch
from tests.test_deploy_watch import FALLBACK, fake_deployment, w


class SearchOnlyMailbox:
    """No mutation API exists. Any extra protocol command is an assertion error."""
    def __init__(self, found=None, error=None):
        self.found = found or {}
        self.error = error
        self.calls = []
        self.conn = self
        self.folder = None

    def connect(self):
        self.calls.append(('connect',))

    def select(self, folder, readonly=False):
        assert readonly is True
        self.calls.append(('select', folder, readonly))
        if self.error == ('select', folder):
            raise RuntimeError('TEST select failure')
        self.folder = folder
        return 1

    def uid(self, *args):
        assert args == ('SEARCH', None, 'HEADER', 'Message-ID', '<TEST-relocated>')
        self.calls.append(('uid', self.folder, args))
        if self.error == ('search', self.folder):
            return 'NO', [b'TEST error']
        if self.error == ('empty_response', self.folder):
            return 'OK', []
        if self.error == ('malformed', self.folder):
            return 'OK', [b'not-a-uid']
        return 'OK', [self.found.get(self.folder, b'')]

    def close(self):
        self.calls.append(('logout',))


def run_tick(box):
    import psycopg2
    conn, cur = MagicMock(), MagicMock()
    conn.__enter__.return_value = conn
    conn.cursor.return_value.__enter__.return_value = cur
    cur.fetchone.side_effect = lambda: {'v':'10', 'n':1, 'last':100, 'p4':False, 'phase':'pre-017'}
    row = {'uid':17415, 'message_id':'<TEST-relocated>', 'decision_evidence':json.dumps(
        {'result':{'moved':True, 'copied':True, 'folder':'AI Reviewed'}})}
    cur.fetchall.side_effect = [[], [row]]
    cfg = types.SimpleNamespace(actions=types.SimpleNamespace(mode='move'),
        folders=types.SimpleNamespace(spam='Junk'),
        imap=types.SimpleNamespace(host='TEST', port=993, mailbox='TEST', password='TEST'))
    def fake_run(*args):
        if args[:2] == ('docker', 'inspect'):
            return json.dumps([{'Image':'TEST', 'RestartCount':0, 'State':{'Running':True}}])
        return ''
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root/'watch-settings.json').write_text(json.dumps(
            {'active':{'robin':100}, 'new_image':'TEST', 'alert_boundary':999}))
        with fake_deployment(), patch.object(w, 'RUN', root), patch.object(w, 'config', return_value=cfg), \
             patch.object(w, 'run', side_effect=fake_run), \
             patch.object(w, 'last_successful_poll', return_value=100), \
             patch.object(w, 'runtime_failures', return_value=[]), \
             patch.object(w, 'runtime_config', return_value={}), \
             patch.object(w, 'evaluate', return_value=({}, [])), \
             patch.object(w, 'rollback', return_value={'TEST':'rollback'}) as rb, \
             patch.object(psycopg2, 'connect', return_value=conn), \
             patch('dokimasia.baseline.resolve_dsn', return_value='TEST'), \
             patch('dokimasia.imap_client.Mailbox', return_value=box), \
             patch.object(w.subprocess, 'run', return_value=types.SimpleNamespace(
                 returncode=0, stdout='', stderr='')), \
             patch('dokimasia.matrix_send.send_to', side_effect=RuntimeError('TEST offline')):
            rc = w.tick()
        return rc, json.loads((root/'watch-latest.json').read_text()), rb


class ReviewRelocationTests(unittest.TestCase):
    def test_trash_relocated_tick_green(self):
        box = SearchOnlyMailbox({'Trash':b'881 882'})
        rc, result, rb = run_tick(box)
        self.assertEqual(result['failures'], [])
        self.assertEqual(rc, 0)
        rb.assert_not_called()
        self.assertEqual(result['mailboxes']['robin']['operator_relocated'],
                         [{'uid':17415, 'folder':'Trash', 'found_uids':[881, 882]}])
        self.assertEqual(result['mailboxes']['robin']['review_verified'], [])
        self.assertEqual(box.calls[-1], ('logout',))

    def test_junk_user_or_rspamd_is_not_loss(self):
        for origin in ('user', 'rspamd'):
            with self.subTest(origin=origin):
                rc, result, rb = run_tick(SearchOnlyMailbox({'Junk':b'54'}))
                self.assertEqual(rc, 0)
                self.assertEqual(result['mailboxes']['robin']['operator_relocated'],
                                 [{'uid':17415, 'folder':'Junk', 'found_uids':[54]}])
                rb.assert_not_called()

    def test_inbox_relocated_green(self):
        rc, result, rb = run_tick(SearchOnlyMailbox({'INBOX':b'18000'}))
        self.assertEqual(rc, 0)
        self.assertEqual(result['mailboxes']['robin']['operator_relocated'][0]['folder'], 'INBOX')
        rb.assert_not_called()

    def test_review_priority_and_legacy_report_preserved(self):
        box = SearchOnlyMailbox({'AI Reviewed':b'100', 'Trash':b'200'})
        rc, result, rb = run_tick(box)
        self.assertEqual(rc, 0)
        self.assertEqual(result['mailboxes']['robin']['review_verified'], [17415])
        self.assertEqual(result['mailboxes']['robin']['operator_relocated'], [])
        self.assertEqual([c[1] for c in box.calls if c[0]=='select'], ['AI Reviewed'])
        rb.assert_not_called()

    def test_genuinely_missing_stays_red_and_rolls_back(self):
        box = SearchOnlyMailbox()
        rc, result, rb = run_tick(box)
        self.assertEqual(rc, 1)
        self.assertIn({'uid':17415, 'reason':'moved_message_missing_in_review',
                       'mailbox':'robin@example.com'}, result['failures'])
        rb.assert_called_once_with('robin', FALLBACK)
        self.assertEqual([c[1] for c in box.calls if c[0]=='select'],
                         ['AI Reviewed', 'Junk', 'Trash', 'INBOX'])

    def test_search_select_errors_never_become_safe_relocations(self):
        for kind in ('select', 'search', 'empty_response', 'malformed'):
            with self.subTest(kind=kind):
                box = SearchOnlyMailbox({'Trash':b'100'}, error=(kind, 'Junk'))
                with self.assertRaises(RuntimeError):
                    run_tick(box)
                self.assertEqual(box.calls[-1], ('logout',))

    def test_missing_mid_not_used_as_a_broad_search(self):
        box = SearchOnlyMailbox()
        with self.assertRaises(ValueError):
            w.verify_review_location(box, '')
        self.assertEqual(box.calls, [])

    def test_duplicate_matches_are_reported_as_uids(self):
        box = SearchOnlyMailbox({'Trash':b'21 21 23'})
        self.assertEqual(w.verify_review_location(box, '<TEST-relocated>'),
                         {'outcome':'operator_relocated', 'folder':'Trash', 'found_uids':[21,23]})

    def test_ai_quarantine_folder_verifies_as_review_verified(self):
        box = SearchOnlyMailbox({'AI Quarantine': b'305'})
        self.assertEqual(
            w.verify_review_location(box, '<TEST-relocated>', review_folder='AI Quarantine'),
            {'outcome': 'review_verified', 'folder': 'AI Quarantine', 'found_uids': [305]},
        )
        self.assertEqual([c[1] for c in box.calls if c[0] == 'select'], ['AI Quarantine'])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
