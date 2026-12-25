"""Unit tests for Phase 2 WS2B passive domain intelligence (zero live network I/O)."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
import socket
import struct
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from dokimasia import passive_intel as pi


def _build_dns_response_packet(
    txid: int,
    qname: str,
    qtype: int,
    answers: list[tuple[bytes, int, bytes]],
    *,
    rcode: int = 0,
    is_response: bool = True,
) -> bytes:
    """Build a synthetic RFC 1035 DNS response packet for offline parser tests."""
    flags = (0x8000 if is_response else 0x0000) | 0x0180 | (rcode & 0x000F)
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = pi._encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    body = bytearray(header + question)
    for owner_wire, rtype, rdata in answers:
        body.extend(owner_wire)
        body.extend(struct.pack("!HHIH", rtype, 1, 300, len(rdata)))
        body.extend(rdata)
    return bytes(body)


class _FakePgCursor:
    def __init__(self, state: dict):
        self.state = state
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())
        self.state["queries"].append((q, params))
        if "to_regclass('dokimasia.passive_domain_cache')" in q:
            self._row = (self.state["has_passive_cache"],)
        elif "to_regclass('dokimasia.passive_domain_quota')" in q:
            self._row = (self.state["has_passive_quota"],)
        elif "to_regclass('dokimasia.rdap_cache')" in q:
            self._row = (self.state["has_rdap_cache"],)
        elif "information_schema.columns" in q and "passive_domain_cache" in q and "has_bimi" in str(params):
            self._row = (self.state.get("has_bimi_cols", True),)
        elif q.startswith("SELECT has_mx, mx_hosts") and "dokimasia.passive_domain_cache" in q:
            dom = params[0]
            self._row = self.state["passive_cache"].get(dom)
        elif q.startswith("INSERT INTO dokimasia.passive_domain_cache"):
            if len(params) == 13:
                (
                    dom, has_mx, mx_hosts, has_spf, spf_policy,
                    has_dmarc, dmarc_policy, has_bimi, bimi_has_vmc,
                    ct_first_seen, ct_age_days, ct_status, checked_at,
                ) = params
                self.state["passive_cache"][dom] = (
                    has_mx, list(mx_hosts), has_spf, spf_policy,
                    has_dmarc, dmarc_policy, has_bimi, bimi_has_vmc,
                    ct_first_seen, ct_age_days, ct_status, checked_at,
                )
            else:
                (
                    dom, has_mx, mx_hosts, has_spf, spf_policy,
                    has_dmarc, dmarc_policy, ct_first_seen, ct_age_days, ct_status, checked_at,
                ) = params
                self.state["passive_cache"][dom] = (
                    has_mx, list(mx_hosts), has_spf, spf_policy,
                    has_dmarc, dmarc_policy, ct_first_seen, ct_age_days, ct_status, checked_at,
                )
            self._row = None
        elif "clock_timestamp() AT TIME ZONE" in q:
            self._row = (self.state["day"],)
        elif "pg_advisory_xact_lock" in q:
            self.state["locks"].append(params)
            self._row = (None,)
        elif q.startswith("INSERT INTO dokimasia.passive_domain_quota"):
            key = (params[0], params[1])
            if "ON CONFLICT (mailbox, day) DO UPDATE" in q:
                limit = int(params[2])
                used = self.state["passive_quota"].get(key, 0)
                if used < limit:
                    self.state["passive_quota"][key] = used + 1
                    self._row = (used + 1,)
                else:
                    self._row = None
            else:
                self.state["passive_quota"].setdefault(key, 0)
                self._row = None
        elif q.startswith("SELECT calls FROM dokimasia.passive_domain_quota"):
            key = (params[0], params[1])
            self._row = (self.state["passive_quota"].get(key, 0),)
        elif q.startswith("UPDATE dokimasia.passive_domain_quota SET calls = calls + 1"):
            key = (params[0], params[1])
            self.state["passive_quota"][key] = self.state["passive_quota"].get(key, 0) + 1
            self._row = None
        elif q.startswith("SELECT created_at, age_days, status, checked_at FROM dokimasia.rdap_cache"):
            self._row = self.state["rdap_cache"].get(params[0])
        elif q.startswith("INSERT INTO dokimasia.rdap_quota"):
            key = (params[0], params[1])
            self.state["rdap_quota"].setdefault(key, 0)
            self._row = None
        elif q.startswith("SELECT calls FROM dokimasia.rdap_quota"):
            key = (params[0], params[1])
            self._row = (self.state["rdap_quota"].get(key, 0),)
        elif q.startswith("UPDATE dokimasia.rdap_quota SET calls = calls + 1"):
            key = (params[0], params[1])
            self.state["rdap_quota"][key] = self.state["rdap_quota"].get(key, 0) + 1
            self._row = None
        elif q.startswith("INSERT INTO dokimasia.rdap_cache"):
            dom, created_at, age_days, status, checked_at = params
            self.state["rdap_cache"][dom] = (created_at, age_days, status, checked_at)
            self._row = None
        else:
            raise AssertionError(f"Unexpected SQL in fake PG cursor: {q}")

    def fetchone(self):
        return self._row


class _FakePgDb:
    def __init__(self, state: dict):
        self.state = state

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return _FakePgCursor(self.state)


class _FakePgStore:
    def __init__(
        self,
        *,
        mailbox: str = "user@example.org",
        has_passive_cache: bool = True,
        has_passive_quota: bool = True,
        has_rdap_cache: bool = False,
        day: date = date(2026, 11, 25),
        vt_map: dict | None = None,
    ):
        self.mailbox = mailbox
        self.dsn = "postgresql://fake/test"
        self.vt_map = dict(vt_map or {})
        self.vt_calls = 0
        self.state = {
            "has_passive_cache": has_passive_cache,
            "has_passive_quota": has_passive_quota,
            "has_rdap_cache": has_rdap_cache,
            "passive_cache": {},
            "passive_quota": {},
            "rdap_cache": {},
            "rdap_quota": {},
            "locks": [],
            "queries": [],
            "day": day,
        }
        self.db = _FakePgDb(self.state)

    def vt_cached(self, host: str, *, now: float):
        self.vt_calls += 1
        return self.vt_map.get(host)


class DomainSafetyGatingTests(unittest.TestCase):
    def test_private_lan_ip_invalid_and_subdomain_rejected_without_io(self):
        rejected = (
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.1",
            "localhost",
            "sub.example.com",
            "internal.local",
            "host.test",
            "sender.example",
            "",
            "   ",
            "not a domain",
        )
        boom_dns = mock.Mock(side_effect=AssertionError("dns_query must not be called"))
        boom_ct = mock.Mock(side_effect=AssertionError("ct_transport must not be called"))
        boom_rdap = mock.Mock(side_effect=AssertionError("rdap_transport must not be called"))
        store = _FakePgStore()

        for bad in rejected:
            with self.subTest(domain=bad):
                d = pi.dns_mail_posture(bad, dns_query=boom_dns)
                self.assertEqual(d["status"], "unavailable")
                self.assertFalse(d["has_mx"])
                self.assertEqual(d["mx_hosts"], [])
                self.assertFalse(d["has_spf"])
                self.assertEqual(d["spf_policy"], "none")
                self.assertFalse(d["has_dmarc"])
                self.assertEqual(d["dmarc_policy"], "missing")

                c = pi.fetch_ct_first_seen(bad, transport=boom_ct)
                self.assertEqual(c["ct_status"], "unavailable")
                self.assertIsNone(c["ct_first_seen"])
                self.assertIsNone(c["ct_age_days"])
                self.assertFalse(c["ct_young"])

                b = pi.lookup_domain_bundle(
                    store,
                    bad,
                    dns_query=boom_dns,
                    ct_transport=boom_ct,
                    rdap_transport=boom_rdap,
                )
                self.assertFalse(b["public"])
                self.assertFalse(b["cached"])
                self.assertFalse(b["young_domain"])
                self.assertIsNone(b["vt"])

        self.assertEqual(boom_dns.call_count, 0)
        self.assertEqual(boom_ct.call_count, 0)
        self.assertEqual(boom_rdap.call_count, 0)
        self.assertEqual(store.state["queries"], [])
        self.assertEqual(store.vt_calls, 0)


class Rfc1035DnsPacketTests(unittest.TestCase):
    def test_encode_and_build_query_supports_dmarc_underscore(self):
        txid, pkt = pi._build_dns_query("_dmarc.example.org", 16, txid=0x1234)
        self.assertEqual(txid, 0x1234)
        hdr = struct.unpack("!HHHHHH", pkt[:12])
        self.assertEqual(hdr, (0x1234, 0x0100, 1, 0, 0, 0))
        decoded, end = pi._decode_dns_name(pkt, 12)
        self.assertEqual(decoded, "_dmarc.example.org")
        qtype, qclass = struct.unpack("!HH", pkt[end:end + 4])
        self.assertEqual((qtype, qclass), (16, 1))

    def test_parse_mx_response_with_name_compression_pointers_and_null_mx(self):
        # Question starts at offset 12: \x07example\x03org\x00
        # Pointer 0xC00C points directly to "example.org".
        ptr_qname = b"\xC0\x0C"
        mx1_rdata = struct.pack("!H", 20) + b"\x03mx2" + ptr_qname
        mx2_rdata = struct.pack("!H", 10) + b"\x03mx1" + ptr_qname
        null_mx_rdata = struct.pack("!H", 0) + b"\x00"
        pkt = _build_dns_response_packet(
            0x4242,
            "example.org",
            15,
            [
                (ptr_qname, 15, mx1_rdata),
                (ptr_qname, 15, mx2_rdata),
                (ptr_qname, 15, null_mx_rdata),
            ],
        )
        records = pi._parse_dns_response(pkt, 0x4242, 15)
        self.assertEqual(records, ["20 mx2.example.org", "10 mx1.example.org", "0 ."])
        self.assertEqual(pi._parse_mx_records(records), ["mx1.example.org", "mx2.example.org"])

    def test_parse_txt_response_concatenates_multi_chunk_strings_and_handles_nxdomain(self):
        ptr_qname = b"\xC0\x0C"
        part1 = b"v=spf1 include:_spf.example.org "
        part2 = b"-all"
        txt_rdata = bytes([len(part1)]) + part1 + bytes([len(part2)]) + part2
        pkt = _build_dns_response_packet(
            0x7777,
            "example.org",
            16,
            [(ptr_qname, 16, txt_rdata)],
        )
        records = pi._parse_dns_response(pkt, 0x7777, 16)
        self.assertEqual(records, ["v=spf1 include:_spf.example.org -all"])

        nx_pkt = _build_dns_response_packet(0x7778, "_dmarc.example.org", 16, [], rcode=3)
        self.assertEqual(pi._parse_dns_response(nx_pkt, 0x7778, 16), [])

    def test_malformed_and_looping_compression_pointers_rejected_safely(self):
        # 1. Self-pointing compression pointer at offset 12 -> 0xC00C
        self_loop = b"\x00" * 12 + b"\xC0\x0C"
        with self.assertRaises(ValueError):
            pi._decode_dns_name(self_loop, 12)

        # 2. Two-node pointer cycle: offset 12 -> 14, offset 14 -> 12
        two_cycle = b"\x00" * 12 + b"\xC0\x0E\xC0\x0C"
        with self.assertRaises(ValueError):
            pi._decode_dns_name(two_cycle, 12)

        # 3. Label followed by backward loop to offset 12
        label_loop = b"\x00" * 12 + b"\x03foo\xC0\x0C"
        with self.assertRaises(ValueError):
            pi._decode_dns_name(label_loop, 12)

        # 4. Out-of-bounds pointer
        oob_ptr = b"\x00" * 12 + b"\xC0\xFF"
        with self.assertRaises(ValueError):
            pi._decode_dns_name(oob_ptr, 12)

        # 5. Truncated pointer at end of packet
        trunc_ptr = b"\x00" * 12 + b"\xC0"
        with self.assertRaises(ValueError):
            pi._decode_dns_name(trunc_ptr, 12)

        # 6. Invalid reserved label flag bits (0x40)
        bad_bits = b"\x00" * 12 + b"\x41a\x00"
        with self.assertRaises(ValueError):
            pi._decode_dns_name(bad_bits, 12)

        # 7. Transaction ID mismatch & SERVFAIL
        valid_pkt = _build_dns_response_packet(0x1111, "example.org", 15, [])
        with self.assertRaises(ValueError):
            pi._parse_dns_response(valid_pkt, 0x2222, 15)
        servfail_pkt = _build_dns_response_packet(0x1111, "example.org", 15, [], rcode=2)
        with self.assertRaises(ValueError):
            pi._parse_dns_response(servfail_pkt, 0x1111, 15)

    def test_read_nameservers_and_udp_fail_open_on_socket_error(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as tmp:
            tmp.write("# comment\nnameserver 198.51.100.53 # inline\nnameserver not-an-ip\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\n")
            tmp.flush()
            self.assertEqual(pi._read_nameservers(tmp.name), ["198.51.100.53", "2001:db8::53"])

        self.assertEqual(pi._read_nameservers("/nonexistent/resolv.conf"), list(pi._DEFAULT_NAMESERVERS))

        class _TimeoutSock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, t):
                pass

            def connect(self, addr):
                pass

            def send(self, data):
                return len(data)

            def recv(self, n):
                raise socket.timeout("timed out")

        with mock.patch("dokimasia.passive_intel.socket.socket", return_value=_TimeoutSock()):
            self.assertIsNone(pi._udp_dns_query("example.org", "MX", timeout=0.1, nameservers=["198.51.100.53"]))

    def test_dns_deadline_includes_forwarder_resolution(self):
        release = threading.Event()

        def stalled(*args):
            release.wait(2)
            return []

        with (
            mock.patch.dict(pi.os.environ, {"DOKIMASIA_DNS_SERVERS": "egress-proxy:5353"}),
            mock.patch.object(socket, "getaddrinfo", side_effect=stalled) as resolve,
            mock.patch.object(socket, "socket") as opened,
        ):
            try:
                start = time.monotonic()
                self.assertIsNone(pi._udp_dns_query("vendor.nl", "A", timeout=0.1))
                self.assertLess(time.monotonic() - start, 1)
                resolve.assert_called_once_with("egress-proxy", 5353, socket.AF_UNSPEC, socket.SOCK_DGRAM)
                opened.assert_not_called()
            finally:
                release.set()

    def test_dns_deadline_shared_by_resolution_udp_and_partial_tcp_reads(self):
        clock = mock.Mock()
        clock.monotonic.return_value = 0.0
        udp, tcp = mock.MagicMock(), mock.MagicMock()
        udp.__enter__.return_value = udp
        tcp.__enter__.return_value = tcp

        def resolve(*args):
            clock.monotonic.return_value += 0.25
            return [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", ("127.0.0.1", 5353))]

        def truncated(_length):
            clock.monotonic.return_value += 0.25
            return udp.send.call_args.args[0][:2] + struct.pack("!HHHHH", 0x8380, 1, 0, 0, 0)

        parts = iter((b"\x00", b"\x0c", b"ab", b"cd"))

        def trickle(_length):
            clock.monotonic.return_value += 0.125
            return next(parts)

        udp.recv.side_effect = truncated
        tcp.recv.side_effect = trickle
        with (
            mock.patch.object(pi, "time", clock),
            mock.patch.object(socket, "getaddrinfo", side_effect=resolve),
            mock.patch.object(socket, "socket", side_effect=[udp, tcp]),
        ):
            self.assertIsNone(pi._udp_dns_query("vendor.nl", "A", timeout=1, nameservers=["egress-proxy:5353"]))
        udp.settimeout.assert_called_with(0.75)
        self.assertEqual(tcp.recv.call_count, 4)
        self.assertEqual([call.args[0] for call in tcp.settimeout.call_args_list[-4:]], [0.5, 0.375, 0.25, 0.125])

    def test_udp_dns_query_roundtrip_with_mock_socket(self):
        captured = {}

        class _ReplySock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, t):
                captured["timeout"] = t

            def connect(self, addr):
                captured["addr"] = addr

            def send(self, data):
                captured["query"] = data
                return len(data)

            def recv(self, n):
                txid = struct.unpack("!H", captured["query"][:2])[0]
                ptr_qname = b"\xC0\x0C"
                rdata = struct.pack("!H", 10) + b"\x04mail" + ptr_qname
                pkt = _build_dns_response_packet(txid, "example.org", 15, [(ptr_qname, 15, rdata)])
                return pkt

        with mock.patch("dokimasia.passive_intel.socket.socket", return_value=_ReplySock()):
            res = pi._udp_dns_query("example.org", "MX", timeout=1.0, nameservers=["198.51.100.53"])
        self.assertEqual(res, ["10 mail.example.org"])
        self.assertEqual(captured["addr"], ("198.51.100.53", 53))


class DnsMailPostureTests(unittest.TestCase):
    def test_mx_preference_sorting_cap_spf_and_dmarc_policies(self):
        def fake_query(name: str, qtype: str, timeout: float):
            if (name, qtype) == ("example.org", "MX"):
                return [
                    "30 MX3.Example.Org.",
                    "10 mx1.example.org.",
                    "40 mx4.example.org.",
                    "20 mx2.example.org",
                    "10 mx1.example.org.",
                ]
            if (name, qtype) == ("example.org", "TXT"):
                return ["site-verify=abc", "v=spf1 include:_spf.example.org -all"]
            if (name, qtype) == ("_dmarc.example.org", "TXT"):
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@example.org"]
            return []

        res = pi.dns_mail_posture("Example.ORG.", dns_query=fake_query)
        self.assertEqual(res["domain"], "example.org")
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["has_mx"])
        self.assertEqual(res["mx_hosts"], ["mx1.example.org", "mx2.example.org", "mx3.example.org"])
        self.assertTrue(res["has_spf"])
        self.assertEqual(res["spf_policy"], "-all")
        self.assertTrue(res["has_dmarc"])
        self.assertEqual(res["dmarc_policy"], "reject")

    def test_spf_and_dmarc_variants_and_missing(self):
        cases = [
            (["v=spf1 ~all"], ["v=DMARC1; p=quarantine; pct=50"], True, "~all", True, "quarantine"),
            (["v=spf1 +all"], ["v=DMARC1; p=none; sp=reject"], True, "+all", True, "none"),
            (["v=spf1 all"], ["v=DMARC1; sp=reject"], True, "+all", True, "missing"),
            (["v=spf1 ?all"], [], True, "?all", False, "missing"),
            (["v=spf1 redirect=other.example.org"], ["unrelated"], True, "none", False, "missing"),
            ([], [], False, "none", False, "missing"),
        ]
        for spf_txt, dmarc_txt, exp_spf, exp_spf_pol, exp_dmarc, exp_dmarc_pol in cases:
            with self.subTest(spf=spf_txt, dmarc=dmarc_txt):
                def q(name: str, qtype: str, timeout: float):
                    if qtype == "MX":
                        return ["0 ."]  # RFC 7505 null MX
                    if name == "_dmarc.example.org":
                        return dmarc_txt
                    return spf_txt

                res = pi.dns_mail_posture("example.org", dns_query=q)
                self.assertEqual(res["status"], "ok")
                self.assertFalse(res["has_mx"])
                self.assertEqual(res["mx_hosts"], [])
                self.assertEqual(res["has_spf"], exp_spf)
                self.assertEqual(res["spf_policy"], exp_spf_pol)
                self.assertEqual(res["has_dmarc"], exp_dmarc)
                self.assertEqual(res["dmarc_policy"], exp_dmarc_pol)

    def test_fail_open_on_timeout(self):
        def timeout_query(name: str, qtype: str, timeout: float):
            raise TimeoutError("simulated DNS timeout")

        res = pi.dns_mail_posture("example.org", dns_query=timeout_query)
        self.assertEqual(res["status"], "unavailable")
        self.assertFalse(res["has_mx"])
        self.assertEqual(res["mx_hosts"], [])
        self.assertFalse(res["has_spf"])
        self.assertEqual(res["spf_policy"], "none")
        self.assertFalse(res["has_dmarc"])
        self.assertEqual(res["dmarc_policy"], "missing")


class CtFirstSeenTests(unittest.TestCase):
    def test_valid_json_young_and_old_and_boundary(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)

        young_payload = json.dumps([
            {"not_before": "2026-11-24T00:00:00"},
            {"not_before": "2026-11-20T00:00:00"},
        ]).encode()
        res_young = pi.fetch_ct_first_seen("fresh-domain.nl", transport=lambda u, t: (200, young_payload), now=now)
        self.assertEqual(res_young["ct_status"], "ok")
        self.assertEqual(res_young["ct_first_seen"], "2026-11-20T00:00:00+00:00")
        self.assertEqual(res_young["ct_age_days"], 5)
        self.assertTrue(res_young["ct_young"])

        old_payload = json.dumps([
            {"not_before": "2026-11-01T00:00:00"},
            {"not_before": "2024-06-15T08:30:00Z"},
        ]).encode()
        res_old = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (200, old_payload), now=now)
        self.assertEqual(res_old["ct_status"], "ok")
        self.assertEqual(res_old["ct_first_seen"], "2024-06-15T08:30:00+00:00")
        self.assertGreater(res_old["ct_age_days"], 300)
        self.assertFalse(res_old["ct_young"])

        # Exact boundary: 30 days is NOT young (< CT_YOUNG_DAYS = 30)
        exact_30 = json.dumps([{"not_before": "2026-10-26T12:00:00Z"}]).encode()
        res_30 = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (200, exact_30), now=now)
        self.assertEqual(res_30["ct_age_days"], 30)
        self.assertFalse(res_30["ct_young"])

    def test_404_and_empty_list_return_not_found(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        r404 = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (404, b""), now=now)
        self.assertEqual(r404["ct_status"], "not_found")
        self.assertFalse(r404["ct_young"])

        r_empty = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (200, b"[]"), now=now)
        self.assertEqual(r_empty["ct_status"], "not_found")
        self.assertFalse(r_empty["ct_young"])

    def test_oversized_truncated_json_extracts_earliest_not_before_safely(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        entry_old = json.dumps({"id": 1, "not_before": "2021-03-10T00:00:00", "common_name": "example.org"})
        entry_pad = json.dumps({"id": 2, "not_before": "2026-11-01T00:00:00", "common_name": "a" * 200})
        # Construct a > MAX_BYTES payload that ends mid-object when sliced at MAX_BYTES
        chunks = ["[", entry_old]
        while sum(len(c) for c in chunks) <= pi.MAX_BYTES + 2048:
            chunks.append("," + entry_pad)
        oversized = "".join(chunks).encode("utf-8")  # intentionally unclosed / > MAX_BYTES
        self.assertGreater(len(oversized), pi.MAX_BYTES)

        res = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (200, oversized), now=now)
        self.assertEqual(res["ct_status"], "ok")
        self.assertEqual(res["ct_first_seen"], "2021-03-10T00:00:00+00:00")
        self.assertGreater(res["ct_age_days"], 1000)
        self.assertFalse(res["ct_young"])

    def test_redirect_refusal_and_network_exception_fail_open(self):
        redir = pi._NoRedirect()
        for code in (301, 302, 303, 307, 308):
            self.assertIsNone(redir.redirect_request(None, None, code, "Redirect", {}, "https://crt.sh/other"))

        r_redir = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (302, b""))
        self.assertEqual(r_redir["ct_status"], "unavailable")
        self.assertFalse(r_redir["ct_young"])

        def boom(url, timeout):
            raise TimeoutError("crt.sh timeout")

        r_err = pi.fetch_ct_first_seen("example.org", transport=boom)
        self.assertEqual(r_err["ct_status"], "unavailable")
        self.assertFalse(r_err["ct_young"])

        r_html = pi.fetch_ct_first_seen("example.org", transport=lambda u, t: (200, b"<html>502 Bad Gateway</html>"))
        self.assertEqual(r_html["ct_status"], "unavailable")


class LookupDomainBundleTests(unittest.TestCase):
    def test_7d_cache_hit_and_expiry_and_cached_vt_only(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        store = _FakePgStore(vt_map={"example.org": {"status": "ok", "malicious": 0, "suspicious": 0, "total": 70}})
        counts = {"dns": 0, "ct": 0}

        def dns_q(name: str, qtype: str, timeout: float):
            counts["dns"] += 1
            if qtype == "MX":
                return ["10 mx1.example.org."]
            if name == "_dmarc.example.org":
                return ["v=DMARC1; p=reject"]
            if name == "default._bimi.example.org":
                return []
            return ["v=spf1 -all"]

        def ct_t(url: str, timeout: float):
            counts["ct"] += 1
            return 200, json.dumps([{"not_before": "2026-11-20T00:00:00"}]).encode()

        # First call -> cold miss, queries DNS (4 queries incl. advisory BIMI) + CT (1 query), writes cache, increments quota
        b1 = pi.lookup_domain_bundle(store, "example.org", dns_query=dns_q, ct_transport=ct_t, now=now)
        self.assertTrue(b1["public"])
        self.assertFalse(b1["cached"])
        self.assertEqual(counts["dns"], 4)
        self.assertEqual(counts["ct"], 1)
        self.assertTrue(b1["dns"]["has_mx"])
        self.assertEqual(b1["dns"]["mx_hosts"], ["mx1.example.org"])
        self.assertEqual(b1["dns"]["spf_policy"], "-all")
        self.assertEqual(b1["dns"]["dmarc_policy"], "reject")
        self.assertEqual(b1["ct"]["ct_status"], "ok")
        self.assertEqual(b1["ct"]["ct_age_days"], 5)
        self.assertTrue(b1["ct"]["ct_young"])
        self.assertTrue(b1["young_domain"])
        self.assertEqual(b1["vt"]["status"], "ok")
        self.assertEqual(store.state["passive_quota"][("user@example.org", date(2026, 11, 25))], 1)

        # Second call 3 days later -> hits 7-day PG cache (zero DNS/CT network calls), age recomputed to 8d
        b2 = pi.lookup_domain_bundle(
            store, "example.org", dns_query=dns_q, ct_transport=ct_t, now=now + timedelta(days=3)
        )
        self.assertTrue(b2["cached"])
        self.assertEqual(counts["dns"], 4)
        self.assertEqual(counts["ct"], 1)
        self.assertEqual(b2["ct"]["ct_age_days"], 8)
        self.assertTrue(b2["ct"]["ct_young"])
        self.assertTrue(b2["young_domain"])

        # Third call 8 days later -> cache expired (> 7d), performs fresh query
        b3 = pi.lookup_domain_bundle(
            store, "example.org", dns_query=dns_q, ct_transport=ct_t, now=now + timedelta(days=8)
        )
        self.assertFalse(b3["cached"])
        self.assertEqual(counts["dns"], 8)
        self.assertEqual(counts["ct"], 2)
        self.assertEqual(b3["ct"]["ct_age_days"], 13)

    def test_negative_cache_24h_ttl_hits_and_expires(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        store = _FakePgStore()
        ct_calls = {"n": 0}

        def ct_not_found(url: str, timeout: float):
            ct_calls["n"] += 1
            return 200, b"[]"

        b1 = pi.lookup_domain_bundle(
            store,
            "example.org",
            dns_query=lambda n, q, t: [],
            ct_transport=ct_not_found,
            now=now,
        )
        self.assertFalse(b1["cached"])
        self.assertEqual(b1["ct"]["ct_status"], "not_found")
        self.assertEqual(ct_calls["n"], 1)

        # Within 24h negative cache -> cache hit, no new CT call
        b2 = pi.lookup_domain_bundle(
            store,
            "example.org",
            dns_query=lambda n, q, t: [],
            ct_transport=ct_not_found,
            now=now + timedelta(hours=12),
        )
        self.assertTrue(b2["cached"])
        self.assertEqual(b2["ct"]["ct_status"], "not_found")
        self.assertEqual(ct_calls["n"], 1)

        # Past 24h negative cache -> re-queries
        b3 = pi.lookup_domain_bundle(
            store,
            "example.org",
            dns_query=lambda n, q, t: [],
            ct_transport=ct_not_found,
            now=now + timedelta(hours=25),
        )
        self.assertFalse(b3["cached"])
        self.assertEqual(ct_calls["n"], 2)

    def test_quota_exhaustion_skips_live_crt_sh(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        store = _FakePgStore(day=date(2026, 11, 25))
        store.state["passive_quota"][("user@example.org", date(2026, 11, 25))] = pi.CT_DAILY_QUOTA
        ct_called = {"n": 0}

        def ct_t(url: str, timeout: float):
            ct_called["n"] += 1
            return 200, b"[]"

        def dns_q(name: str, qtype: str, timeout: float):
            return ["10 mx.example.org."] if qtype == "MX" else []

        res = pi.lookup_domain_bundle(store, "example.org", dns_query=dns_q, ct_transport=ct_t, now=now)
        self.assertEqual(ct_called["n"], 0)
        self.assertTrue(res["public"])
        self.assertFalse(res["cached"])
        self.assertTrue(res["dns"]["has_mx"])
        self.assertEqual(res["ct"]["ct_status"], "unavailable")
        self.assertEqual(res["ct"].get("reason"), "quota")
        self.assertFalse(res["ct"]["ct_young"])
        self.assertFalse(res["young_domain"])
        # Quota exhaustion must not poison passive_domain_cache with a 24h negative entry
        self.assertNotIn("example.org", store.state["passive_cache"])

    def test_nl_gdpr_rdap_unavailable_with_5d_ct_sets_young_domain_true(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        store = _FakePgStore(has_rdap_cache=True)

        # .nl RDAP omits registration event under GDPR -> rdap returns registered_no_age / young=False
        rdap_nl_gdpr = json.dumps({"ldhName": "fresh-domain.nl", "events": []}).encode()
        ct_5d = json.dumps([{"not_before": "2026-11-20T10:00:00Z"}]).encode()

        def dns_q(name: str, qtype: str, timeout: float):
            if qtype == "MX":
                return ["10 mail.fresh-domain.nl."]
            if name == "_dmarc.fresh-domain.nl":
                return []
            if name == "default._bimi.fresh-domain.nl":
                return []
            return ["v=spf1 ~all"]

        res = pi.lookup_domain_bundle(
            store,
            "fresh-domain.nl",
            dns_query=dns_q,
            ct_transport=lambda u, t: (200, ct_5d),
            rdap_transport=lambda u, t: (200, rdap_nl_gdpr),
            now=now,
        )
        self.assertTrue(res["public"])
        self.assertEqual(res["rdap"]["status"], "registered_no_age")
        self.assertFalse(res["rdap"]["young"])
        self.assertEqual(res["ct"]["ct_status"], "ok")
        self.assertEqual(res["ct"]["ct_age_days"], 5)
        self.assertTrue(res["ct"]["ct_young"])
        self.assertTrue(res["young_domain"])

    def test_missing_sql_027_and_stub_store_degrade_gracefully(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        # 1. PG store where SQL 027 tables do not exist yet -> fail-open, zero unquota'd CT calls
        pg_no_027 = _FakePgStore(has_passive_cache=False, has_passive_quota=False)
        ct_calls = {"n": 0}
        res_no_027 = pi.lookup_domain_bundle(
            pg_no_027,
            "example.org",
            ct_transport=lambda u, t: (ct_calls.__setitem__("n", ct_calls["n"] + 1) or (200, b"[]")),
            now=now,
        )
        self.assertTrue(res_no_027["public"])
        self.assertFalse(res_no_027["cached"])
        self.assertEqual(ct_calls["n"], 0)
        self.assertEqual(res_no_027["ct"]["ct_status"], "unavailable")

        # 2. Non-PG stub store with injected transports & cached VT
        stub = SimpleNamespace(
            vt_cached=lambda host, *, now: {"status": "ok", "malicious": 1, "suspicious": 0, "total": 60}
        )
        ct_5d = json.dumps([{"not_before": "2026-11-20T00:00:00Z"}]).encode()
        res_stub = pi.lookup_domain_bundle(
            stub,
            "example.org",
            dns_query=lambda n, q, t: ["10 mx.example.org"] if q == "MX" else [],
            ct_transport=lambda u, t: (200, ct_5d),
            now=now,
        )
        self.assertTrue(res_stub["public"])
        self.assertFalse(res_stub["cached"])
        self.assertTrue(res_stub["dns"]["has_mx"])
        self.assertTrue(res_stub["ct"]["ct_young"])
        self.assertTrue(res_stub["young_domain"])
        self.assertEqual(res_stub["vt"]["malicious"], 1)

    def test_pre_014_passive_domain_cache_without_bimi_columns_degrades_cleanly(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        pg_pre_014 = _FakePgStore()
        pg_pre_014.state["has_bimi_cols"] = False

        def dns_q(name: str, qtype: str, timeout: float):
            if qtype == "MX":
                return ["10 mx.pre014.org"]
            if name.startswith("_dmarc."):
                return ["v=DMARC1; p=reject"]
            if name.startswith("default._bimi."):
                return ["v=BIMI1; l=https://pre014.org/logo.svg; a=https://pre014.org/vmc.pem"]
            return ["v=spf1 -all"]

        res1 = pi.lookup_domain_bundle(
            pg_pre_014,
            "pre014.org",
            dns_query=dns_q,
            ct_transport=lambda u, t: (200, b'[{"not_before":"2020-01-01T00:00:00Z"}]'),
            now=now,
        )
        self.assertTrue(res1["dns"]["has_bimi"])
        self.assertTrue(res1["dns"]["bimi_has_vmc"])
        # Stored row uses legacy 10-column cache tuple without BIMI columns.
        self.assertEqual(len(pg_pre_014.state["passive_cache"]["pre014.org"]), 10)
        res2 = pi.lookup_domain_bundle(
            pg_pre_014,
            "pre014.org",
            now=now + timedelta(hours=1),
        )
        self.assertTrue(res2["cached"])
        self.assertFalse(res2["dns"]["has_bimi"])
        self.assertFalse(res2["dns"]["bimi_has_vmc"])


if __name__ == "__main__":
    unittest.main()
