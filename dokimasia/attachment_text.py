"""Bounded local attachment payment evidence. Never parse untrusted documents in-process.

Bytes/text are transient; callers persist only redacted payment evidence. A missing
or denied sandbox is a coverage failure, never an in-process fallback or clean scan.
"""
from __future__ import annotations

import base64
import binascii
import glob
import hashlib
from html.parser import HTMLParser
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
TIMEOUT = 18
MESSAGE_BUDGET_S = 35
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
MAX_INLINE_DATA_IMAGES = 4
MAX_INLINE_DATA_CANDIDATES = 16
MAX_HTML_DATA_SCAN_BYTES = 10 * 1024 * 1024
_ALLOWED_OCR_LANGS = frozenset(('eng', 'nld', 'deu'))
DATA_IMAGE_TYPES = {
    'image/png': 'png',
    'image/jpeg': 'jpeg',
    'image/jpg': 'jpeg',
    'image/svg+xml': 'svg',
}
_HTML_DATA_IMG_TAGS = frozenset(('img', 'input', 'source', 'image'))
_HTML_DATA_IMG_ATTRS = frozenset(('src', 'href', 'xlink:href'))


def _decode_data_image_uri(uri: str, *, max_bytes: int = MAX_INPUT) -> tuple[str, bytes] | None:
    """Decode one `data:image/...;base64,...` URI safely without regexes."""
    raw = str(uri or '').strip()
    if len(raw) < 16 or raw[:5].lower() != 'data:':
        return None
    comma = raw.find(',', 5)
    if comma <= 5:
        return None
    meta = raw[5:comma]
    tokens = [tok.strip().lower() for tok in meta.split(';') if tok.strip()]
    if not tokens:
        return None
    kind = DATA_IMAGE_TYPES.get(tokens[0])
    if not kind or 'base64' not in tokens[1:]:
        return None
    b64_raw = raw[comma + 1:]
    if not b64_raw or len(b64_raw) > max_bytes * 2:
        return None
    b64_clean = ''.join(b64_raw.split())
    if not b64_clean or len(b64_clean) > ((max_bytes * 4) // 3) + 16:
        return None
    if len(b64_clean) % 4 in (2, 3) and '=' not in b64_clean:
        b64_clean += '=' * (4 - (len(b64_clean) % 4))
    try:
        data = base64.b64decode(b64_clean, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not data or len(data) > max_bytes:
        return None
    if kind in ('png', 'jpeg') and len(data) < MIN_QR_IMAGE_BYTES:
        return None
    return kind, data


_ASCII_LOWER = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')


def _iter_css_data_urls(text: str, *, max_items: int = MAX_INLINE_DATA_IMAGES * 4) -> list[str]:
    """Extract `data:image/...` URIs from CSS `url(...)` declarations in O(N) time."""
    s = str(text or '')
    if not s:
        return []
    lower = s.translate(_ASCII_LOWER)
    if 'data:image/' not in lower:
        return []
    out: list[str] = []
    pos = 0
    n = len(s)
    while pos < n and len(out) < max_items:
        idx = lower.find('url(', pos)
        if idx < 0:
            break
        cur = idx + 4
        while cur < n and s[cur].isspace():
            cur += 1
        if cur >= n:
            break
        quote = s[cur] if s[cur] in ("'", '"') else ''
        if quote:
            cur += 1
            end = s.find(quote, cur)
            if end < 0:
                break
            cand = s[cur:end].strip()
            close_paren = s.find(')', end + 1)
            pos = (close_paren + 1) if close_paren >= 0 else (end + 1)
        else:
            end = s.find(')', cur)
            if end < 0:
                break
            cand = s[cur:end].strip()
            pos = end + 1
        if cand[:11].translate(_ASCII_LOWER) == 'data:image/':
            out.append(cand)
    return out


class _HtmlDataImageExtractor(HTMLParser):
    """Stdlib HTMLParser collector for inline base64 data-URI images and SVG snippets."""

    def __init__(self, *, max_images: int = MAX_INLINE_DATA_IMAGES, skip_hashes: set[str] | None = None):
        super().__init__(convert_charrefs=True)
        self.limit = max(0, int(max_images))
        self.candidate_limit = 0 if self.limit <= 0 else max(self.limit, MAX_INLINE_DATA_CANDIDATES)
        self.seen: set[str] = set(skip_hashes or ())
        self.items: list[tuple[str, bytes, str]] = []
        self._in_style = 0
        self._style_chunks: list[str] = []
        self._style_len = 0

    def _add_candidate(self, uri: str) -> None:
        if len(self.items) >= self.candidate_limit:
            return
        decoded = _decode_data_image_uri(uri)
        if decoded is None:
            return
        kind, data = decoded
        sha = hashlib.sha256(data).hexdigest()
        if sha in self.seen:
            return
        self.seen.add(sha)
        self.items.append((kind, data, sha))

    def _flush_style(self) -> None:
        if not self._style_chunks:
            return
        css = ''.join(self._style_chunks)
        self._style_chunks.clear()
        self._style_len = 0
        for cand in _iter_css_data_urls(css, max_items=max(4, self.candidate_limit * 4)):
            self._add_candidate(cand)
            if len(self.items) >= self.candidate_limit:
                break

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = (tag or '').lower()
        if t == 'style':
            self._in_style += 1
        if len(self.items) >= self.candidate_limit:
            return
        for raw_name, raw_val in attrs:
            if not raw_val:
                continue
            attr = (raw_name or '').lower()
            val = raw_val.strip()
            if not val:
                continue
            if t in _HTML_DATA_IMG_TAGS and attr in _HTML_DATA_IMG_ATTRS and val[:11].lower() == 'data:image/':
                self._add_candidate(val)
            elif attr == 'style' and 'data:image/' in val.lower():
                for cand in _iter_css_data_urls(val, max_items=max(4, self.candidate_limit * 2)):
                    self._add_candidate(cand)
                    if len(self.items) >= self.candidate_limit:
                        break
            if len(self.items) >= self.candidate_limit:
                break

    def handle_endtag(self, tag: str) -> None:
        if (tag or '').lower() == 'style' and self._in_style > 0:
            self._in_style -= 1
            if self._in_style == 0:
                self._flush_style()

    def handle_data(self, data: str) -> None:
        if self._in_style > 0 and data and len(self.items) < self.candidate_limit and self._style_len < MAX_HTML_DATA_SCAN_BYTES:
            remaining = MAX_HTML_DATA_SCAN_BYTES - self._style_len
            chunk = data[:remaining]
            self._style_chunks.append(chunk)
            self._style_len += len(chunk)

    def close(self) -> None:
        self._flush_style()
        super().close()


def _extract_html_data_images(
    html_text: str,
    *,
    max_images: int = MAX_INLINE_DATA_IMAGES,
    skip_hashes: set[str] | None = None,
) -> list[tuple[str, bytes, str]]:
    """Return deduplicated `(kind, data, sha256)` images from inline `data:image/` URIs in HTML."""
    if not html_text or max_images <= 0:
        return []
    bounded = html_text[:MAX_HTML_DATA_SCAN_BYTES]
    if 'data:image/' not in bounded.lower():
        return []
    parser = _HtmlDataImageExtractor(max_images=max_images, skip_hashes=skip_hashes)
    try:
        parser.feed(bounded)
        parser.close()
    except Exception:
        pass
    items = parser.items
    if len(items) <= max_images:
        return items
    ranked = sorted(
        enumerate(items),
        key=lambda pair: (0 if pair[1][0] == 'svg' else 1, -len(pair[1][1]), pair[0]),
    )
    return [item for _idx, item in ranked[:max_images]]


def _validated_ocr_langs(raw: str) -> str:
    if not raw:
        return ''
    selected: list[str] = []
    for tok in re.split(r'[+,]', str(raw)):
        lang = tok.strip().lower()
        if lang in _ALLOWED_OCR_LANGS and lang not in selected:
            selected.append(lang)
    return '+'.join(selected)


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
    ocr_langs = _validated_ocr_langs(os.environ.get('DOKIMASIA_OCR_LANGS', ''))
    if ocr_langs:
        cmd += ['--setenv', 'DOKIMASIA_OCR_LANGS', ocr_langs]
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


def extract_sandboxed(kind, data, *, timeout: float | None = None):
    if kind not in ALL_SANDBOX_KINDS:
        return {'status': 'unsupported'}
    if len(data) > MAX_INPUT:
        return {'status': 'limit'}
    eff_timeout = TIMEOUT if timeout is None else max(0.0, float(timeout))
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
                sent = 0; out = bytearray(); deadline = time.monotonic() + eff_timeout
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
            if 'ocr_timed_out' in result and not isinstance(result['ocr_timed_out'], bool):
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
    ocr_timed_out = False
    budget_exceeded = False
    msg_deadline = time.monotonic() + MESSAGE_BUDGET_S
    active_content: list[dict] = []
    total = 0; count = 0; img_count = 0; inline_img_count = 0
    seen_img_hashes: set[str] = set()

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
            img_sha = hashlib.sha256(data).hexdigest()
            if img_sha in seen_img_hashes:
                continue
            seen_img_hashes.add(img_sha)
            total += len(data)
            img_count += 1
            img_item = {'index': index, 'sha256': img_sha}
            if time.monotonic() >= msg_deadline:
                budget_exceeded = True
                coverage.append(dict(img_item, status='budget_exceeded'))
                continue
            from .attachment_channel import extract_external
            result = extract_external(img_kind, data)
            status = result.get('status')
            if status == 'ok':
                for h in result.get('qr_hosts') or ():
                    if isinstance(h, str) and h and h not in qr_hosts:
                        qr_hosts.append(h)
                _collect_ocr(result, img_item, set())
                if result.get('ocr_timed_out') is True:
                    ocr_timed_out = True
                    coverage.append(dict(img_item, status='ocr_timeout'))
            elif status == 'timeout':
                ocr_timed_out = True
                coverage.append(dict(img_item, status='timeout'))
            continue
        if mime == 'text/html' and not name and part.get_content_disposition() != 'attachment':
            if not enabled or inline_img_count >= MAX_INLINE_DATA_IMAGES or img_count >= MAX_ATTACHMENTS:
                continue
            raw_payload = part.get_payload()
            if isinstance(raw_payload, str) and len(raw_payload) > MAX_HTML_DATA_SCAN_BYTES * 2:
                continue
            raw_bytes = part.get_payload(decode=True)
            if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
                continue
            if len(raw_bytes) > MAX_HTML_DATA_SCAN_BYTES:
                raw_bytes = raw_bytes[:MAX_HTML_DATA_SCAN_BYTES]
            charset = part.get_content_charset() or 'utf-8'
            try:
                html_text = bytes(raw_bytes).decode(charset, errors='replace')
            except LookupError:
                html_text = bytes(raw_bytes).decode('utf-8', errors='replace')
            from .attachment_channel import extract_external
            for d_kind, d_bytes, d_sha in _extract_html_data_images(
                html_text,
                max_images=MAX_INLINE_DATA_IMAGES - inline_img_count,
                skip_hashes=seen_img_hashes,
            ):
                if d_sha in seen_img_hashes:
                    continue
                if inline_img_count >= MAX_INLINE_DATA_IMAGES or img_count >= MAX_ATTACHMENTS:
                    break
                if len(d_bytes) > MAX_INPUT or total + len(d_bytes) > MAX_TOTAL:
                    continue
                seen_img_hashes.add(d_sha)
                total += len(d_bytes)
                img_count += 1
                inline_img_count += 1
                inline_item = {'index': index, 'sha256': d_sha, 'inline_data_uri': True}
                if time.monotonic() >= msg_deadline:
                    budget_exceeded = True
                    coverage.append(dict(inline_item, status='budget_exceeded'))
                    break
                result = extract_external(d_kind, d_bytes)
                status = result.get('status')
                if status == 'ok':
                    for h in result.get('qr_hosts') or ():
                        if isinstance(h, str) and h and h not in qr_hosts:
                            qr_hosts.append(h)
                    _collect_ocr(result, inline_item, set())
                    if result.get('ocr_timed_out') is True:
                        ocr_timed_out = True
                        coverage.append(dict(inline_item, status='ocr_timeout'))
                elif status == 'timeout':
                    if d_kind in ('png', 'jpeg'):
                        ocr_timed_out = True
                    coverage.append(dict(inline_item, status='timeout'))
                raw_link_hosts = result.get('link_hosts')
                if d_kind == 'svg' and isinstance(raw_link_hosts, list):
                    for h in raw_link_hosts[:MAX_LINK_HOSTS]:
                        if isinstance(h, str) and h and len(h) <= 253:
                            all_link_hosts.add(h)
                            svg_link_hosts.add(h)
                if d_kind == 'svg' and status == 'active_content':
                    raw_reasons = result.get('active_reasons')
                    reasons = sorted({
                        r for r in (raw_reasons if isinstance(raw_reasons, list) else ())
                        if isinstance(r, str) and r and len(r) <= 64
                    })[:MAX_ACTIVE_REASONS]
                    active_content.append({'kind': 'svg', 'reasons': reasons})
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
        if kind == 'svg':
            seen_img_hashes.add(item['sha256'])
        if time.monotonic() >= msg_deadline:
            budget_exceeded = True
            coverage.append(dict(item, status='budget_exceeded'))
            continue
        from .attachment_channel import extract_external
        result = extract_external(kind, data)
        status = result['status']
        cov_status = 'ocr_timeout' if (status == 'ok' and result.get('ocr_timed_out') is True) else status
        coverage.append(dict(item, status=cov_status))
        if result.get('ocr_timed_out') is True:
            ocr_timed_out = True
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
    if ocr_timed_out:
        findings['ocr_timed_out'] = True
    if budget_exceeded:
        findings['budget_exceeded'] = True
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
