"""IMAPS family preference and fallback; no real DNS, sockets or credentials."""
import errno
import socket
import ssl
import unittest
from unittest.mock import Mock, call, patch

from dokimasia import imap_client


class DualStackIMAPTests(unittest.TestCase):
    def setUp(self):
        # Use the predecessor class as the control when backtesting.
        cls = getattr(imap_client, 'DualStackIMAP4SSL', imap_client.imaplib.IMAP4_SSL)
        self.client = cls.__new__(cls)
        self.client.host = 'mail.example.test'
        self.client.port = 993
        self.client.ssl_context = Mock()
        self.a = ('192.0.2.1', 993)
        self.aaaa = ('2001:db8::1', 993, 0, 0)
        self.v4 = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', self.a)
        self.v6 = (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', self.aaaa)

    def test_prefer_ipv6_with_verified_hostname_and_restore_timeout(self):
        sock = Mock()
        with patch.object(socket, 'getaddrinfo', return_value=[self.v4, self.v6]) as resolve, \
                patch.object(socket, 'socket', return_value=sock) as create:
            tls = self.client._create_socket(15)
        resolve.assert_called_once_with(self.client.host, 993, socket.AF_UNSPEC,
                                        socket.SOCK_STREAM, 0, socket.AI_ADDRCONFIG)
        create.assert_called_once_with(*self.v6[:3])
        sock.connect.assert_called_once_with(self.aaaa)
        self.assertEqual(sock.settimeout.call_args_list, [call(3), call(15)])
        self.client.ssl_context.wrap_socket.assert_called_once_with(sock, server_hostname=self.client.host)
        self.assertIs(tls, self.client.ssl_context.wrap_socket.return_value)

    def test_no_ipv6_route_falls_back_to_ipv4(self):
        bad, good = Mock(), Mock()
        bad.connect.side_effect = OSError(errno.ENETUNREACH, 'TEST')
        with patch.object(socket, 'getaddrinfo', return_value=[self.v4, self.v6]), \
                patch.object(socket, 'socket', side_effect=[bad, good]) as create:
            self.client._create_socket(15)
        self.assertEqual(create.call_args_list, [call(*self.v6[:3]), call(*self.v4[:3])])
        bad.close.assert_called_once_with()
        good.connect.assert_called_once_with(self.a)
        self.client.ssl_context.wrap_socket.assert_called_once_with(good, server_hostname=self.client.host)

    def test_no_aaaa_uses_ipv4_directly(self):
        sock = Mock()
        with patch.object(socket, 'getaddrinfo', return_value=[self.v4]), \
                patch.object(socket, 'socket', return_value=sock) as create:
            self.client._create_socket(15)
        create.assert_called_once_with(*self.v4[:3])
        sock.connect.assert_called_once_with(self.a)

    def test_tls_verification_error_is_not_retried_or_swallowed(self):
        sock = Mock()
        self.client.ssl_context.wrap_socket.side_effect = ssl.SSLCertVerificationError('TEST')
        with patch.object(socket, 'getaddrinfo', return_value=[self.v6, self.v4]), \
                patch.object(socket, 'socket', return_value=sock) as create:
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.client._create_socket(15)
        sock.close.assert_called_once_with()
        create.assert_called_once()

    def test_mailbox_preserves_verified_context_and_login(self):
        with patch.object(imap_client, 'DualStackIMAP4SSL') as connect:
            connect.return_value.capability.return_value = ('OK', [b'IMAP4rev1 UIDPLUS CONDSTORE'])
            box = imap_client.Mailbox(self.client.host, 993, 'TEST', 'TEST', timeout=10)
            box.connect()
        self.assertEqual(connect.call_args.args, (self.client.host, 993))
        self.assertEqual(connect.call_args.kwargs['timeout'], 10)
        ctx = connect.call_args.kwargs['ssl_context']
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        connect.return_value.login.assert_called_once_with('TEST', 'TEST')
