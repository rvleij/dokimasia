"""Bounded local Unix stream protocol; no filenames, disk payloads or network."""
import json
import os
import socket
import time

MAX_INPUT = 4 * 1024 * 1024
MAX_OUTPUT = 650_000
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
    sock.settimeout(max(0.001, deadline - time.monotonic()))
    sock.sendall(len(payload).to_bytes(4, 'big') + payload)


ALLOWED_KINDS = ('pdf', 'docx', 'xlsx', 'pptx', 'png', 'jpeg', 'svg', 'ics')


def extract_external(kind, data):
    if kind not in ALLOWED_KINDS or len(data) > MAX_INPUT:
        return {'status': 'limit'}
    try:
        deadline = time.monotonic() + DEADLINE
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(DEADLINE)
            sock.connect(os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', SOCKET))
            send(sock, kind.encode('ascii') + b'\n' + data, deadline)
            result = json.loads(receive(sock, MAX_OUTPUT, deadline))
        if not isinstance(result, dict):
            return {'status': 'invalid_output'}
        qr_hosts = result.get('qr_hosts', [])
        link_hosts = result.get('link_hosts', [])
        active_reasons = result.get('active_reasons', [])
        ocr_text = result.get('ocr_text', '')
        ocr_hosts = result.get('ocr_hosts', [])
        ocr_used = result.get('ocr_used', False)
        ocr_timed_out = result.get('ocr_timed_out', False)
        if (not isinstance(result.get('status'), str)
                or not isinstance(result.get('text', ''), str)
                or len(result.get('text', '')) > 100_000
                or not isinstance(qr_hosts, list) or len(qr_hosts) > 10
                or any(not isinstance(h, str) or len(h) > 253 for h in qr_hosts)
                or not isinstance(link_hosts, list) or len(link_hosts) > 20
                or any(not isinstance(h, str) or len(h) > 253 for h in link_hosts)
                or not isinstance(active_reasons, list) or len(active_reasons) > 20
                or any(not isinstance(r, str) or len(r) > 64 for r in active_reasons)
                or not isinstance(ocr_text, str) or len(ocr_text) > MAX_OCR_TEXT
                or not isinstance(ocr_hosts, list) or len(ocr_hosts) > MAX_OCR_HOSTS
                or any(not isinstance(h, str) or not h or len(h) > 253 for h in ocr_hosts)
                or not isinstance(ocr_used, bool)
                or not isinstance(ocr_timed_out, bool)):
            return {'status': 'invalid_output'}
        return result
    except (OSError, ValueError):
        return {'status': 'extractor_unavailable'}
