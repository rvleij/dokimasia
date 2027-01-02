"""Bounded local Unix stream protocol; no filenames, disk payloads or network."""
from contextvars import ContextVar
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
MAX_DIAGNOSTICS = 1024
telemetry_callback = ContextVar('attachment_telemetry_callback', default=None)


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
# Uppercase aliases explicitly request v2 without increasing the input frame.
# A v1 peer rejects them before invoking the sandbox.
V2_KINDS = {kind.upper().encode('ascii'): kind.encode('ascii') for kind in ALLOWED_KINDS}
OCR_FAILURES = ('timeout', 'cpu_limit', 'rc_nonzero', 'no_binary', 'oversized', 'render_err')

# Canonical pure attachment-coverage classification shared by extractor, Stage 1,
# Stage 2, and diagnostics (zero imports from features.py to keep EXTRACTOR_FILES self-contained).
RISKY_EXTENSIONS = frozenset({
    'html', 'htm', 'js', 'mjs', 'iso', 'img', 'hta', 'scr', 'lnk', 'vbs', 'exe', 'jar',
})
BENIGN_UNSUPPORTED_BUCKETS = frozenset({'signature', 'image', 'audio_video', 'text', 'other'})
BLOCKING_UNSUPPORTED_BUCKETS = frozenset({'archive', 'office', 'message', 'risky'})
UNSUPPORTED_BUCKETS = BENIGN_UNSUPPORTED_BUCKETS | BLOCKING_UNSUPPORTED_BUCKETS


def is_blocking_coverage_entry(entry: object) -> bool:
    """Return True when an attachment_coverage entry must block payment/lowering checks."""
    if not isinstance(entry, dict):
        return False
    status = str(entry.get('status') or '').strip()
    if status == 'ok':
        return False
    if status == 'unsupported':
        return str(entry.get('mime_bucket') or '').strip() not in BENIGN_UNSUPPORTED_BUCKETS
    return True


def has_blocking_coverage_gap(coverage) -> bool:
    """Return True if any entry in attachment_coverage represents a blocking gap."""
    return any(is_blocking_coverage_entry(r) for r in (coverage or ()))


_RESULT_FIELDS = {
    'status', 'text', 'qr_hosts', 'link_hosts', 'active_reasons', 'ocr_text', 'ocr_hosts', 'ocr_used', 'ocr_timed_out'
}
_EMPTY_RESULTS = {
    'limit', 'encrypted', 'invalid', 'unsupported', 'invalid_output', 'timeout',
    'sandbox_failed', 'sandbox_unavailable', 'invalid_request', 'busy',
}
_HOST = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+')
_REASON = re.compile(r'[a-z0-9_]{1,64}')
_MAILBOX_TAG = re.compile(r'[a-z0-9][a-z0-9._-]{0,47}')
MAX_HEADER_EXTRA = 64


def normalize_mailbox_tag(raw) -> str:
    """Return a bounded ASCII mailbox fairness tag, or '' when absent/invalid."""
    if not isinstance(raw, str):
        return ''
    cand = raw.strip().lower()
    return cand if _MAILBOX_TAG.fullmatch(cand) else ''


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


def _bounded(value, maximum, minimum=0):
    return type(value) is int and minimum <= value <= maximum


def _valid_page(page):
    required = {'page_no', 'render_ms', 'ocr_ms', 'ocr_chars', 'outcome'}
    if not isinstance(page, dict) or not required <= page.keys() <= required | {'width', 'height', 'ocr_langs'}:
        return False
    if not (_bounded(page['page_no'], 2, 1) and _bounded(page['ocr_chars'], MAX_OCR_TEXT)
            and _bounded(page['render_ms'], DEADLINE * 1000) and _bounded(page['ocr_ms'], DEADLINE * 1000)
            and page['outcome'] in ('ok', 'no_text', *OCR_FAILURES)):
        return False
    if 'width' in page or 'height' in page:
        if not (_bounded(page.get('width'), 4096, 1) and _bounded(page.get('height'), 4096, 1)):
            return False
    if 'ocr_langs' in page:
        langs = page['ocr_langs']
        if not isinstance(langs, str) or len(langs) > 15:
            return False
        parts = langs.split('+')
        if len(parts) != len(set(parts)) or not set(parts) <= {'eng', 'nld', 'deu', 'fra'}:
            return False
    return bool(page['ocr_chars']) == (page['outcome'] == 'ok')


def _valid_diagnostics(data, *, from_server):
    if not isinstance(data, dict):
        return False
    timing = {'lock_wait_ms', 'exec_ms', 'total_ms'} if from_server else set()
    if not all(_bounded(data.get(k), DEADLINE * 1000) for k in timing):
        return False
    if from_server and data.keys() == timing:  # no worker reply, e.g. lock timeout
        return True
    if data.keys() != timing | {'pages', 'qr_failed', 'links_failed'}:
        return False
    pages = data['pages']
    return (type(data['qr_failed']) is bool and type(data['links_failed']) is bool
            and isinstance(pages, list) and len(pages) <= 2 and all(_valid_page(p) for p in pages)
            and (len(pages) < 2 or pages[0]['page_no'] < pages[1]['page_no']))


def decode_frame(raw, diagnostics, *, from_server=False):
    """Keep the original result schema independent from optional numeric diagnostics.

    ASCII RS cannot occur unescaped inside a JSON string. Each record gets its
    own duplicate-key checks. A bad second record cannot suppress a valid first.
    """
    if len(raw) > MAX_OUTPUT:
        return {'status': 'limit'}
    body, _, extra = raw.partition(b'\x1e')
    result = decode_result(body)
    if diagnostics is not None and 0 < len(extra) <= MAX_DIAGNOSTICS and result['status'] != 'invalid_output':
        try:
            data = json.loads(extra, object_pairs_hook=_unique_fields)
            if _valid_diagnostics(data, from_server=from_server):
                diagnostics.update(data)
        except (ValueError, RecursionError):
            pass
    return result


def report_attachment(number, kind, status, duration_ms=0, *, diagnostics=None, **metrics):
    """Client-side only. Never pass a request, result, filename or exception to the recorder."""
    callback = telemetry_callback.get()
    if callback is None:
        return
    try:
        pages = []
        if diagnostics:
            for key in ('lock_wait_ms', 'exec_ms', 'total_ms', 'qr_failed', 'links_failed'):
                if key in diagnostics:
                    metrics[key] = diagnostics[key]
            if 'pages' in diagnostics:
                pages = diagnostics['pages']
                metrics.update(ocr_attempted=bool(pages), ocr_pages=len(pages),
                               ocr_timed_out=any(p['outcome'] == 'timeout' for p in pages),
                               ocr_ms=sum(p['ocr_ms'] for p in pages))
                for page in pages:
                    if page['outcome'] in OCR_FAILURES:
                        metrics.setdefault('ocr_fail_reason', page['outcome'])
                    if 'ocr_langs' in page:
                        metrics.setdefault('ocr_langs', page['ocr_langs'])
        callback('attachment', status, duration_ms, attachment_no=number, kind=kind, **metrics)
        for page in pages:
            fields = {k: v for k, v in page.items() if k != 'outcome'}
            callback('ocr_page', page['outcome'], page['render_ms'] + page['ocr_ms'],
                     attachment_no=number, **fields)
    except Exception:
        pass  # Diagnostics must not change coverage or verdicts.


def extract_external(kind, data, *, deadline=None, diagnostics=None, mailbox=None):
    if kind not in ALLOWED_KINDS or len(data) > MAX_INPUT:
        return {'status': 'limit'}
    now = time.monotonic()
    deadline = now + DEADLINE if deadline is None else min(deadline, now + DEADLINE)
    if deadline <= now:
        return {'status': 'timeout'}
    try:
        request = kind.encode('ascii')
        mb_tag = normalize_mailbox_tag(
            mailbox
            if mailbox is not None
            else (os.environ.get('DOKIMASIA_MAILBOX_LABEL') or os.environ.get('DOKIMASIA_USER', ''))
        ) if data else ''
        if diagnostics is not None and data:
            base_versions = (request.upper(), request)
        else:
            base_versions = (request,)
        if mb_tag:
            tagged = base_versions[0] + b';mb=' + mb_tag.encode('ascii')
            versions = (tagged, *base_versions)
        else:
            versions = base_versions
        for idx, wire_kind in enumerate(versions):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {'status': 'timeout'}
                sock.settimeout(remaining)
                sock.connect(os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', SOCKET))
                send(sock, wire_kind + b'\n' + data, deadline)
                raw = receive(sock, MAX_OUTPUT, deadline)
            is_last = idx == len(versions) - 1
            if wire_kind == request:
                return decode_result(raw)
            result = decode_frame(raw, diagnostics, from_server=True)
            if is_last or result != {'status': 'invalid_request'} or b'\x1e' in raw:
                return result
            # Only an explicit refusal from an older server retries, sharing the initial deadline.
    except TimeoutError:
        return {'status': 'timeout'}
    except (OSError, ValueError):
        return {'status': 'extractor_unavailable'}
