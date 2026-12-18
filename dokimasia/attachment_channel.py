"""Bounded local Unix stream protocol; no filenames, disk payloads or network."""
import json
import os
import re
import socket
import time

MAX_INPUT = 4 * 1024 * 1024
MAX_OUTPUT = 650_000
MAX_LINK_HOSTS = 20
MAX_ACTIVE_REASONS = 16
MAX_OCR_TEXT = 8_000
MAX_OCR_HOSTS = 10
DEADLINE = 25
SOCKET = '/run/dokimasia-extractor/extractor.sock'


def read_exact(sock, count, deadline):
    out = bytearray()
    while len(out) < count:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        if time.monotonic() >= deadline:
            raise TimeoutError
        chunk = sock.recv(min(count - len(out), 65536))
        if not chunk:
            raise ValueError('short frame')
        out.extend(chunk)
    return bytes(out)


def receive(sock, maximum, deadline):
    size = int.from_bytes(read_exact(sock, 4, deadline), 'big')
    if size > maximum:
        raise ValueError('oversized frame')
    return read_exact(sock, size, deadline)


def send(sock, payload, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    sock.settimeout(remaining)
    sock.sendall(len(payload).to_bytes(4, 'big') + payload)


ALLOWED_KINDS = ('pdf', 'docx', 'xlsx', 'pptx', 'png', 'jpeg', 'svg', 'ics')


_RESULT_FIELDS = {
    'status', 'text', 'qr_hosts', 'link_hosts', 'active_reasons', 'ocr_text', 'ocr_hosts', 'ocr_used', 'ocr_timed_out'
}
_EMPTY_RESULTS = {
    'limit', 'encrypted', 'invalid', 'unsupported', 'invalid_output', 'timeout',
    'sandbox_failed', 'sandbox_unavailable', 'invalid_request',
}
_HOST = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+')
_REASON = re.compile(r'[a-z0-9_]{1,64}')


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate result fields')
    return result


def decode_result(raw: bytes) -> dict:
    """Apply one result contract at both the subprocess and the socket boundary."""
    invalid = {'status': 'invalid_output'}
    if len(raw) > MAX_OUTPUT:
        return {'status': 'limit'}
    try:
        result = json.loads(raw, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        return invalid
    if not isinstance(result, dict) or result.keys() - _RESULT_FIELDS:
        return invalid
    status = result.get('status')
    if not isinstance(status, str):
        return invalid
    # A PDF with no usable content can still report a verified OCR timeout.
    if (status == 'timeout' and result.get('ocr_timed_out') is True
            and result.keys() <= {'status', 'text', 'ocr_used', 'ocr_timed_out'}
            and isinstance(result.get('text', ''), str) and not result.get('text', '').strip()
            and len(result.get('text', '')) <= 100_000
            and isinstance(result.get('ocr_used', False), bool)):
        return result
    if status in _EMPTY_RESULTS:
        return result if len(result) == 1 else invalid
    if status not in ('ok', 'no_text', 'active_content', 'external_resource'):
        return invalid
    if status == 'ok' and 'text' not in result:
        return invalid
    for field, cap in (('text', 100_000), ('ocr_text', MAX_OCR_TEXT)):
        value = result.get(field, '')
        if not isinstance(value, str) or len(value) > cap or re.search(r'[\x00\ud800-\udfff]', value):
            return invalid
    if any(not isinstance(result.get(k, False), bool) for k in ('ocr_used', 'ocr_timed_out')):
        return invalid
    for field, cap in (('qr_hosts', 10), ('link_hosts', MAX_LINK_HOSTS), ('ocr_hosts', MAX_OCR_HOSTS)):
        hosts = result.get(field, [])
        if not isinstance(hosts, list) or len(hosts) > cap or any(
                not isinstance(h, str) or len(h) > 253 or not _HOST.fullmatch(h) for h in hosts):
            return invalid
    reasons = result.get('active_reasons', [])
    if not isinstance(reasons, list) or len(reasons) > MAX_ACTIVE_REASONS or any(
            not isinstance(r, str) or not _REASON.fullmatch(r) for r in reasons):
        return invalid
    if bool(reasons) != (status == 'active_content'):
        return invalid
    return result


def extract_external(kind, data, *, deadline=None):
    if kind not in ALLOWED_KINDS or len(data) > MAX_INPUT:
        return {'status': 'limit'}
    now = time.monotonic()
    deadline = now + DEADLINE if deadline is None else min(deadline, now + DEADLINE)
    if deadline <= now:
        return {'status': 'timeout'}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(deadline - now)
            sock.connect(os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', SOCKET))
            send(sock, kind.encode('ascii') + b'\n' + data, deadline)
            return decode_result(receive(sock, MAX_OUTPUT, deadline))
    except TimeoutError:
        return {'status': 'timeout'}
    except (OSError, ValueError):
        return {'status': 'extractor_unavailable'}
