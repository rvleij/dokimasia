"""Bounded local attachment payment evidence. Never parse untrusted documents in-process.

Bytes/text are transient; callers persist only redacted payment evidence. A missing
or denied sandbox is a coverage failure, never an in-process fallback or clean scan.
"""
from __future__ import annotations

import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import time

from .bills import extract_body_ibans
from datetime import date
import re


def payment_fields(text):
    """Conservative labelled fields, transient only; never used as trust evidence."""
    amounts = set()
    dates = set()
    for line in text.splitlines():
        if re.search(r'(?i)\b(total|totaal|te betalen|amount due)\b', line):
            for match in re.finditer(r'(?<![\d.,])(\d{1,6})[.,](\d{2})(?![\d.,])', line):
                amounts.add(int(match[1]) * 100 + int(match[2]))
        if re.search(r'(?i)\b(due date|vervaldatum|vervalt op)\b', line):
            for match in re.finditer(r'\b(\d{4}-\d{2}-\d{2}|\d{2}[-/]\d{2}[-/]\d{4})\b', line):
                raw = match[1]
                try:
                    if raw[4:5] != '-':
                        day, month, year = re.split('[-/]', raw)
                        raw = f'{year}-{month}-{day}'
                    dates.add(date.fromisoformat(raw).isoformat())
                except ValueError:
                    pass
    return {'amount_cents': next(iter(amounts)) if len(amounts) == 1 else None,
            'due_date': next(iter(dates)) if len(dates) == 1 else ''}

MAX_INPUT = 4 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_ATTACHMENTS = 8
MAX_OUTPUT = 650_000
TIMEOUT = 8
TYPES = {'application/pdf': 'pdf',
         'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
         'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
         'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx'}
IMAGE_TYPES = {'image/png': 'png', 'image/jpeg': 'jpeg', 'image/jpg': 'jpeg'}
EXTRA_TYPES = {'image/svg+xml': 'svg', 'text/calendar': 'ics', 'application/ics': 'ics'}
PAYMENT_KINDS = frozenset(('pdf', 'docx', 'xlsx', 'pptx'))
ALL_DOC_KINDS = frozenset(('pdf', 'docx', 'xlsx', 'pptx', 'svg', 'ics'))
ALL_SANDBOX_KINDS = frozenset(('pdf', 'docx', 'xlsx', 'pptx', 'png', 'jpeg', 'svg', 'ics'))
MAX_LINK_HOSTS = 20
MAX_ACTIVE_REASONS = 16
MAX_OCR_TEXT = 8_000
MAX_OCR_HOSTS = 10
MAX_OCR_EXCERPT = 4_000
MIN_QR_IMAGE_BYTES = 512


def _tessdata_dir() -> str:
    dirs = [d for d in sorted(glob.glob('/usr/share/tesseract-ocr/*/tessdata'), reverse=True)
            if os.path.isdir(d)]
    for d in dirs:
        if os.path.isfile(os.path.join(d, 'eng.traineddata')):
            return d
    return dirs[0] if dirs else ''


def sandbox_command(kind):
    bwrap = shutil.which('bwrap')
    spec = importlib.util.find_spec('pymupdf')
    if not bwrap or not spec or not spec.origin:
        raise RuntimeError('sandbox unavailable')
    parser = str(Path(spec.origin).parent)
    # No home, /app, /etc, secrets, socket, host /proc or input/output filesystem.
    cmd = [bwrap, '--unshare-all', '--die-with-parent', '--new-session',
           '--cap-drop', 'ALL', '--clearenv',
           '--setenv', 'LD_LIBRARY_PATH', '/usr/local/lib',
           '--setenv', 'OMP_THREAD_LIMIT', '1']
    tessdata = _tessdata_dir()
    if tessdata:
        cmd += ['--setenv', 'TESSDATA_PREFIX', tessdata]
    cmd += ['--ro-bind', '/usr', '/usr']
    for directory in ('/lib', '/lib64'):
        if Path(directory).exists():
            cmd += ['--ro-bind', directory, directory]
    cmd += ['--ro-bind', parser, '/parser/pymupdf']
    zspec = importlib.util.find_spec('pyzbar')
    if zspec and zspec.origin:
        cmd += ['--ro-bind', str(Path(zspec.origin).parent), '/parser/pyzbar']
    cmd += ['--ro-bind', str(Path(__file__).with_name('attachment_worker.py')), '/worker.py',
            '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/',
            sys.executable, '-I', '-S', '-c',
            "import sys,runpy;sys.path.insert(0,'/parser');sys.argv=['/worker.py',sys.argv[1]];runpy.run_path('/worker.py',run_name='__main__')",
            kind]
    return cmd


def extract_sandboxed(kind, data):
    if kind not in ALL_SANDBOX_KINDS:
        return {'status': 'unsupported'}
    if len(data) > MAX_INPUT:
        return {'status': 'limit'}
    try:
        cmd = sandbox_command(kind)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={}, start_new_session=True) as proc:
            assert proc.stdin is not None and proc.stdout is not None
            # Stream both directions; a malicious parser cannot fill an unbounded
            # communicate() buffer or stall while the parent writes its input.
            os.set_blocking(proc.stdin.fileno(), False)
            os.set_blocking(proc.stdout.fileno(), False)
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdin, selectors.EVENT_WRITE)
                sel.register(proc.stdout, selectors.EVENT_READ)
                sent = 0; out = bytearray(); deadline = time.monotonic() + TIMEOUT
                try:
                    while sel.get_map():
                        if time.monotonic() >= deadline:
                            raise TimeoutError
                        for key, _ in sel.select(min(0.1, max(0, deadline - time.monotonic()))):
                            if key.fileobj is proc.stdin:
                                try:
                                    sent += os.write(proc.stdin.fileno(), data[sent:sent + 65536])
                                except BrokenPipeError:
                                    sent = len(data)
                                if sent == len(data):
                                    sel.unregister(proc.stdin); proc.stdin.close()
                            else:
                                chunk = os.read(proc.stdout.fileno(), 65536)
                                if not chunk:
                                    sel.unregister(proc.stdout)
                                else:
                                    out.extend(chunk)
                                    if len(out) > MAX_OUTPUT:
                                        raise OverflowError
                    proc.wait(timeout=max(0.01, deadline - time.monotonic()))
                except (TimeoutError, subprocess.TimeoutExpired, OverflowError, OSError) as exc:
                    os.killpg(proc.pid, signal.SIGKILL); proc.wait()
                    return {'status': 'limit' if isinstance(exc, OverflowError) else
                            'timeout' if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) else 'sandbox_failed'}
            if proc.returncode:
                return {'status': 'sandbox_failed'}
            result = json.loads(out)
            if not isinstance(result, dict) or not isinstance(result.get('status'), str):
                return {'status': 'invalid_output'}
            if not isinstance(result.get('text', ''), str) or len(result.get('text', '')) > 100_000:
                return {'status': 'limit'}
            qr_hosts = result.get('qr_hosts')
            if qr_hosts is not None and (
                not isinstance(qr_hosts, list)
                or len(qr_hosts) > 10
                or any(not isinstance(h, str) or len(h) > 253 for h in qr_hosts)
            ):
                return {'status': 'invalid_output'}
            link_hosts = result.get('link_hosts')
            if link_hosts is not None and (
                not isinstance(link_hosts, list)
                or len(link_hosts) > MAX_LINK_HOSTS
                or any(not isinstance(h, str) or not h or len(h) > 253 for h in link_hosts)
            ):
                return {'status': 'invalid_output'}
            active_reasons = result.get('active_reasons')
            if active_reasons is not None and (
                not isinstance(active_reasons, list)
                or len(active_reasons) > MAX_ACTIVE_REASONS
                or any(not isinstance(r, str) or not r or len(r) > 64 for r in active_reasons)
            ):
                return {'status': 'invalid_output'}
            if 'ocr_text' in result and (
                not isinstance(result['ocr_text'], str) or len(result['ocr_text']) > MAX_OCR_TEXT
            ):
                return {'status': 'invalid_output'}
            if 'ocr_hosts' in result and (
                not isinstance(result['ocr_hosts'], list)
                or len(result['ocr_hosts']) > MAX_OCR_HOSTS
                or any(not isinstance(h, str) or not h or len(h) > 253 for h in result['ocr_hosts'])
            ):
                return {'status': 'invalid_output'}
            if 'ocr_used' in result and not isinstance(result['ocr_used'], bool):
                return {'status': 'invalid_output'}
            return result
    except (OSError, RuntimeError, ValueError):
        return {'status': 'sandbox_unavailable'}


def inspect_attachments(msg) -> tuple[list[dict], list[dict], list[str], dict]:
    """Single bounded offline extraction pass returning (accounts, coverage, qr_hosts, findings).

    Zero raw attachment bytes or extracted text are ever persisted; `ocr_text_excerpt`
    in `findings` is strictly transient in-memory for Phase-1 signal/TOAD/LLM inspection.
    """
    accounts: list[dict] = []
    coverage: list[dict] = []
    qr_hosts: list[str] = []
    all_link_hosts: set[str] = set()
    pdf_uri_hosts: set[str] = set()
    svg_link_hosts: set[str] = set()
    ics_link_hosts: set[str] = set()
    office_link_hosts: set[str] = set()
    ocr_link_hosts: set[str] = set()
    ocr_text_chunks: list[str] = []
    ocr_text_len = 0
    ocr_used = False
    active_content: list[dict] = []
    total = 0; count = 0; img_count = 0

    def _collect_ocr(result: dict, attachment_meta: dict, seen_ibans: set[str]) -> None:
        nonlocal ocr_text_len, ocr_used
        if result.get('ocr_used') is True:
            ocr_used = True
        ocr_text = result.get('ocr_text')
        if isinstance(ocr_text, str) and ocr_text.strip():
            fields = payment_fields(ocr_text)
            for account in extract_body_ibans(ocr_text):
                iban = account.get('iban')
                if iban and iban in seen_ibans:
                    continue
                if iban:
                    seen_ibans.add(iban)
                accounts.append(dict(account, source='received_attachment',
                                     attachment=attachment_meta, **fields))
            if ocr_text_len < MAX_OCR_EXCERPT:
                piece = ocr_text.strip()
                remaining = MAX_OCR_EXCERPT - ocr_text_len
                if remaining > 0:
                    clipped = piece[:remaining]
                    ocr_text_chunks.append(clipped)
                    ocr_text_len += len(clipped) + 1
        raw_ocr_hosts = result.get('ocr_hosts')
        if isinstance(raw_ocr_hosts, list):
            for h in raw_ocr_hosts[:MAX_OCR_HOSTS]:
                if isinstance(h, str) and h and len(h) <= 253:
                    ocr_link_hosts.add(h)
                    all_link_hosts.add(h)

    # Building/promoting this source never activates extraction: exact opt-in.
    # Disabled means no payload decode, socket probe or local fallback.
    enabled = os.environ.get('DOKIMASIA_ATTACHMENT_EXTRACTION') == '1'
    for index, part in enumerate(msg.walk()):
        if part.is_multipart():
            continue
        name = part.get_filename() or ''
        mime = (part.get_content_type() or '').lower()
        img_kind = IMAGE_TYPES.get(mime)
        if not img_kind and name:
            ext = Path(name.lower()).suffix.removeprefix('.')
            if ext in ('png', 'jpg', 'jpeg'):
                img_kind = 'jpeg' if ext == 'jpg' else ext
        if img_kind:
            if not enabled or img_count >= MAX_ATTACHMENTS:
                continue
            payload = part.get_payload()
            if not isinstance(payload, str) or len(payload) > MAX_INPUT * 2:
                continue
            data = part.get_payload(decode=True) or b''
            if len(data) < MIN_QR_IMAGE_BYTES or len(data) > MAX_INPUT or total + len(data) > MAX_TOTAL:
                continue
            total += len(data)
            img_count += 1
            img_item = {'index': index, 'sha256': hashlib.sha256(data).hexdigest()}
            from .attachment_channel import extract_external
            result = extract_external(img_kind, data)
            if result.get('status') == 'ok':
                for h in result.get('qr_hosts') or ():
                    if isinstance(h, str) and h and h not in qr_hosts:
                        qr_hosts.append(h)
                _collect_ocr(result, img_item, set())
            continue
        if (not name and part.get_content_disposition() != 'attachment'
                and mime not in TYPES and mime not in EXTRA_TYPES):
            continue
        count += 1
        if count > MAX_ATTACHMENTS:
            coverage.append({'index': index, 'status': 'attachment_count_limit'})
            break
        item: dict = {'index': index}
        if not enabled:
            coverage.append(dict(item, status='disabled')); continue
        kind = TYPES.get(mime) or EXTRA_TYPES.get(mime) or Path(name.lower()).suffix.removeprefix('.')
        if kind not in ALL_DOC_KINDS:
            coverage.append(dict(item, status='unsupported')); continue
        # Limit encoded MIME size before decoding; parent already holds the message.
        payload = part.get_payload()
        if not isinstance(payload, str) or len(payload) > MAX_INPUT * 2:
            coverage.append(dict(item, status='limit')); continue
        data = part.get_payload(decode=True) or b''
        total += len(data)
        if len(data) > MAX_INPUT or total > MAX_TOTAL:
            coverage.append(dict(item, status='limit')); continue
        item['sha256'] = hashlib.sha256(data).hexdigest()
        from .attachment_channel import extract_external
        result = extract_external(kind, data)
        status = result['status']
        coverage.append(dict(item, status=status))
        if status == 'ok' and kind in PAYMENT_KINDS:
            seen_ibans: set[str] = set()
            doc_text = result.get('text', '')
            doc_fields = payment_fields(doc_text)
            for account in extract_body_ibans(doc_text):
                if account.get('iban'):
                    seen_ibans.add(account['iban'])
                accounts.append(dict(account, source='received_attachment', attachment=item,
                                     **doc_fields))
            for h in result.get('qr_hosts') or ():
                if isinstance(h, str) and h and h not in qr_hosts:
                    qr_hosts.append(h)
            if kind == 'pdf':
                _collect_ocr(result, item, seen_ibans)
        raw_link_hosts = result.get('link_hosts')
        if isinstance(raw_link_hosts, list):
            for h in raw_link_hosts[:MAX_LINK_HOSTS]:
                if isinstance(h, str) and h and len(h) <= 253:
                    all_link_hosts.add(h)
                    if kind == 'pdf':
                        pdf_uri_hosts.add(h)
                    elif kind == 'svg':
                        svg_link_hosts.add(h)
                    elif kind == 'ics':
                        ics_link_hosts.add(h)
                    elif kind in ('docx', 'xlsx', 'pptx'):
                        office_link_hosts.add(h)
        if status == 'active_content':
            raw_reasons = result.get('active_reasons')
            reasons = sorted({
                r for r in (raw_reasons if isinstance(raw_reasons, list) else ())
                if isinstance(r, str) and r and len(r) <= 64
            })[:MAX_ACTIVE_REASONS]
            active_content.append({'kind': kind, 'reasons': reasons})
    ocr_text_excerpt = '\n'.join(ocr_text_chunks)[:MAX_OCR_EXCERPT].strip()
    findings: dict = {
        'link_hosts': sorted(all_link_hosts),
        'pdf_uri_hosts': sorted(pdf_uri_hosts),
        'svg_link_hosts': sorted(svg_link_hosts),
        'ics_link_hosts': sorted(ics_link_hosts),
        'office_link_hosts': sorted(office_link_hosts),
        'active_content': active_content,
    }
    if ocr_used or ocr_link_hosts or ocr_text_excerpt:
        findings['ocr_link_hosts'] = sorted(ocr_link_hosts)
        findings['ocr_text_excerpt'] = ocr_text_excerpt
        findings['ocr_used'] = bool(ocr_used or ocr_link_hosts or ocr_text_excerpt)
    return accounts, coverage, qr_hosts, findings


def payment_and_qr(msg):
    """Single bounded offline extraction pass returning (payment_accounts, doc_coverage, qr_hosts)."""
    accounts, coverage, qr_hosts, _findings = inspect_attachments(msg)
    return accounts, coverage, qr_hosts


_ORIG_PAYMENT_AND_QR = payment_and_qr


def payment_accounts(msg):
    accounts, coverage, _qr, _findings = inspect_attachments(msg)
    return accounts, coverage


def durable_payment(payment):
    """Zero new raw-IBAN retention for attachments; no new retention obligation.

    Existing body evidence remains unchanged. Hash/index and changed/count evidence
    stay in the existing incident; not the attachment, filename or extracted text.
    """
    accounts = []
    attachment_ibans = set()
    body_ibans = {item['iban'] for item in payment['accounts']
                  if item['source'] != 'received_attachment'}
    for item in payment['accounts']:
        if item['source'] == 'received_attachment':
            attachment_ibans.add(item['iban'])
            accounts.append({k: v for k, v in item.items() if k not in ('iban', 'amount_cents', 'due_date')})
        else:
            accounts.append(item)
    return dict(payment, accounts=accounts,
                unknown_accounts=[i for i in payment['unknown_accounts']
                                  if i not in attachment_ibans or i in body_ibans],
                attachment_unknown_count=len(set(payment['unknown_accounts']) & attachment_ibans))
