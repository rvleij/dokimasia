"""Real two-container acceptance, plus framed protocol failure boundaries."""
import ctypes
import json
import os
import socket
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
from attachment_harness import require_extractor_socket, require_seccomp_hardening
from dokimasia import attachment_channel as ch, attachment_text as at
from tests.attachment_client_probe import probe
from tests.test_attachment_payment import pdf, NEW_IBAN


class ChannelAcceptance(unittest.TestCase):
    def test_real_external_pdf(self):
        require_extractor_socket(self)
        r = ch.extract_external('pdf', pdf(NEW_IBAN))
        self.assertEqual(r['status'], 'ok')
        self.assertIn(NEW_IBAN, r['text'])

    def test_diagnostics_opt_in_preserves_real_v1_result(self):
        require_extractor_socket(self)
        document = pdf(NEW_IBAN)
        legacy = ch.extract_external('pdf', document)
        diagnostics = {}
        self.assertEqual(ch.extract_external('pdf', document, diagnostics=diagnostics), legacy)
        self.assertEqual(set(diagnostics), {'exec_ms', 'lock_wait_ms', 'total_ms',
                                            'pages', 'qr_failed', 'links_failed'})
        self.assertNotIn(NEW_IBAN, json.dumps(diagnostics))

    def test_external_input_limit(self):
        self.assertEqual(ch.extract_external('pdf', b'x' * (ch.MAX_INPUT + 1)), {'status': 'limit'})

    def test_missing_server_never_falls_back(self):
        with patch.dict(os.environ, DOKIMASIA_EXTRACTOR_SOCKET='/tmp/TEST-missing.sock'), \
             patch.object(at, 'extract_sandboxed', side_effect=AssertionError('local fallback')):
            self.assertEqual(ch.extract_external('pdf', pdf(NEW_IBAN))['status'], 'extractor_unavailable')

    def test_bad_frames_do_not_poison_next_request(self):
        require_extractor_socket(self)
        path = os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', ch.SOCKET)
        for payload in (b'evil\n', b'pdf\ninvalid'):
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(path)
                ch.send(s, payload, time.monotonic()+8)
                result=json.loads(ch.receive(s, ch.MAX_OUTPUT, time.monotonic()+8))
                self.assertIn(result['status'], ('invalid_request', 'invalid'))
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path);s.sendall((ch.MAX_INPUT+6).to_bytes(4,'big'))
        self.test_real_external_pdf()

    def test_read_exact_absolute_deadline(self):
        a,b=socket.socketpair()
        try:
            with self.assertRaises(TimeoutError):
                ch.read_exact(a, 4, time.monotonic()-1)
        finally:a.close();b.close()

    def test_client_has_no_namespace_exception(self):
        require_seccomp_hardening(self)
        result_path = os.environ.get('DOKIMASIA_ATTACHMENT_CLIENT_PROBE_RESULT')
        if result_path:
            # Mixed-profile discovery consumes the fixed probe from a separate
            # client container; local sandbox tests retain the extractor profile.
            rc, errno, status = json.loads(Path(result_path).read_text(encoding='utf-8'))
        else:
            rc, errno, status = probe()
        self.assertEqual(rc,-1)
        self.assertEqual(errno,1)
        self.assertEqual(status,'sandbox_failed')

    def test_forbidden_syscall_remains_blocked(self):
        require_seccomp_hardening(self)
        libc=ctypes.CDLL(None,use_errno=True)
        self.assertEqual(libc.syscall(321,0,0,0),-1)
        self.assertEqual(ctypes.get_errno(),1)
