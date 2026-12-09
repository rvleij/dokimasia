"""Executed only inside attachment_text's empty-root, offline bubblewrap sandbox."""
import json
import re
import resource
import sys
from urllib.parse import urlparse

MAX_INPUT = 4 * 1024 * 1024
MAX_TEXT = 100_000
MAX_QR_PAGES = 3
MAX_QR_HOSTS = 10
MAX_LINK_HOSTS = 20
MAX_XML_NODES = 10_000
MAX_IMAGE_DIM = 4096
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}\\]+", re.IGNORECASE)
_CTRL_WS_RE = re.compile(r"[\x00-\x20\x7f]+")
_ICS_FIELDS = frozenset(("SUMMARY", "DESCRIPTION", "LOCATION", "URL", "ORGANIZER", "ATTACH"))
_OFFICE_DANGEROUS_REL_SUFFIXES = (
    "/attachedtemplate",
    "/oleobject",
    "/frame",
    "/externallinkpath",
    "/subdocument",
    "/externalink",
    "/externallink",
)
_OFFICE_DANGEROUS_SCHEMES = (
    "ms-msdt:",
    "mhtml:",
    "file:",
    "smb:",
    "javascript:",
    "vbscript:",
    "search-ms:",
)


def _extract_http_hosts(text_or_urls) -> list[str]:
    """Extract sorted unique lowercased http/https hostnames offline (zero network)."""
    if not text_or_urls:
        return []
    items = [text_or_urls] if isinstance(text_or_urls, str) else text_or_urls
    hosts: set[str] = set()
    for item in items:
        if not isinstance(item, str) or not item:
            continue
        for raw in URL_RE.findall(item):
            cand = raw.rstrip(".,;:!?")
            try:
                parsed = urlparse(cand)
            except ValueError:
                continue
            if parsed.scheme.lower() not in ("http", "https"):
                continue
            host = (parsed.hostname or "").strip().lower().rstrip(".")
            if host and len(host) <= 253 and HOST_RE.fullmatch(host):
                hosts.add(host)
                if len(hosts) >= MAX_LINK_HOSTS:
                    break
        if len(hosts) >= MAX_LINK_HOSTS:
            break
    return sorted(hosts)[:MAX_LINK_HOSTS]


def _split_ics_line(line: str) -> tuple[str, str] | None:
    in_quotes = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ':' and not in_quotes:
            return line[:idx], line[idx + 1:]
    return None


def _unescape_ics(val: str) -> str:
    return re.sub(r"\\([nN,;\\])", lambda m: "\n" if m.group(1) in ("n", "N") else m.group(1), val)


def _qr_hosts_from_pixmap(pix) -> list[str]:
    """Decode QR URLs from a single PyMuPDF grayscale Pixmap using libzbar0/pyzbar (offline)."""
    try:
        import ctypes.util
        import glob as _glob
        _orig_find = ctypes.util.find_library
        def _find_zbar(name):
            if name == 'zbar':
                for pat in ('/usr/lib/*-linux-gnu/libzbar.so.0', '/usr/lib/libzbar.so.0', '/lib/*-linux-gnu/libzbar.so.0'):
                    hits = _glob.glob(pat)
                    if hits:
                        return hits[0]
            return _orig_find(name)
        ctypes.util.find_library = _find_zbar
        from pyzbar.pyzbar import decode as zbar_decode, ZBarSymbol
    except Exception:
        return []
    if pix.width <= 0 or pix.height <= 0 or pix.width > MAX_IMAGE_DIM or pix.height > MAX_IMAGE_DIM:
        return []
    hosts: list[str] = []
    try:
        codes = zbar_decode((bytes(pix.samples), pix.width, pix.height), symbols=[ZBarSymbol.QRCODE])
    except Exception:
        return []
    for code in codes:
        try:
            raw = (code.data or b"").decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        if not raw.lower().startswith(("http://", "https://")):
            continue
        host = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
        if host and len(host) <= 253 and HOST_RE.fullmatch(host) and host not in hosts:
            hosts.append(host)
            if len(hosts) >= MAX_QR_HOSTS:
                break
    return hosts


def extract(kind, data):
    if len(data) > MAX_INPUT:
        return {'status': 'limit'}
    if kind in ('png', 'jpeg'):
        import pymupdf
        with pymupdf.open(stream=data, filetype=kind) as doc:
            if doc.page_count < 1:
                return {'status': 'invalid'}
            page = doc[0]
            rect = page.rect
            if rect.width > MAX_IMAGE_DIM or rect.height > MAX_IMAGE_DIM:
                return {'status': 'limit'}
            pix = page.get_pixmap(colorspace=pymupdf.csGRAY, alpha=False)
            qr_hosts = _qr_hosts_from_pixmap(pix)
            return {'status': 'ok', 'text': '', 'qr_hosts': qr_hosts}
    if kind == 'pdf':
        import pymupdf
        with pymupdf.open(stream=data, filetype='pdf') as doc:
            if doc.needs_pass:
                return {'status': 'encrypted'}
            if doc.page_count > 100 or doc.xref_length() > 50_000:
                return {'status': 'limit'}
            # No JS engine, attachment opening, link traversal or URL resolution.
            # Refuse active/embedded content rather than interpreting its text as safe.
            forbidden = ('/JavaScript', '/JS', '/OpenAction', '/AA', '/Launch',
                         '/EmbeddedFile', '/RichMedia', '/XFA', '/SubmitForm', '/GoToR')
            for xref in range(1, doc.xref_length()):
                obj = doc.xref_object(xref)
                if any(token in obj for token in forbidden):
                    return {'status': 'active_content', 'active_reasons': ['pdf_active_object']}
            chunks = []; size = 0; qr_hosts: list[str] = []
            link_hosts_set: set[str] = set()
            for idx, page in enumerate(doc):
                text = page.get_text()
                size += len(text)
                if size > MAX_TEXT:
                    return {'status': 'limit'}
                chunks.append(text)
                if len(link_hosts_set) < MAX_LINK_HOSTS:
                    try:
                        for link in page.get_links()[:500]:
                            uri = link.get('uri') if isinstance(link, dict) else None
                            if isinstance(uri, str) and uri:
                                for h in _extract_http_hosts(uri):
                                    link_hosts_set.add(h)
                                    if len(link_hosts_set) >= MAX_LINK_HOSTS:
                                        break
                            if len(link_hosts_set) >= MAX_LINK_HOSTS:
                                break
                    except Exception:
                        pass
                if idx < MAX_QR_PAGES and len(qr_hosts) < MAX_QR_HOSTS:
                    try:
                        pix = page.get_pixmap(dpi=150, colorspace=pymupdf.csGRAY, alpha=False)
                        for h in _qr_hosts_from_pixmap(pix):
                            if h not in qr_hosts and len(qr_hosts) < MAX_QR_HOSTS:
                                qr_hosts.append(h)
                    except Exception:
                        pass
            text = '\n'.join(chunks)
            link_hosts = sorted(link_hosts_set)[:MAX_LINK_HOSTS]
            out = {'status': 'ok' if (text.strip() or qr_hosts or link_hosts) else 'no_text', 'text': text}
            if qr_hosts:
                out['qr_hosts'] = qr_hosts
            if link_hosts:
                out['link_hosts'] = link_hosts
            return out
    if kind == 'svg':
        import xml.etree.ElementTree as ET
        normalized = data.replace(b'\x00', b'').upper()
        if b'<!DOCTYPE' in normalized or b'<!ENTITY' in normalized:
            return {'status': 'active_content', 'active_reasons': ['svg_xml_entity']}
        raw_text = data.decode('utf-8', errors='replace')
        try:
            root = ET.fromstring(raw_text)
        except ET.ParseError:
            return {'status': 'invalid'}
        active_reasons: set[str] = set()
        raw_urls: list[str] = []
        text_chunks: list[str] = []
        text_len = 0
        nodes = 0
        for elem in root.iter():
            nodes += 1
            if nodes > MAX_XML_NODES:
                return {'status': 'limit'}
            local_tag = elem.tag.rsplit('}', 1)[-1].lower() if isinstance(elem.tag, str) else ''
            if local_tag == 'script':
                active_reasons.add('svg_script')
            elif local_tag == 'foreignobject':
                active_reasons.add('svg_foreign_object')
            for attr_name, attr_val in elem.attrib.items():
                if not isinstance(attr_name, str):
                    continue
                local_attr = attr_name.rsplit('}', 1)[-1].rsplit(':', 1)[-1].lower()
                val = attr_val if isinstance(attr_val, str) else ''
                if local_attr.startswith('on'):
                    active_reasons.add('svg_event_handler')
                if local_attr in ('href', 'src', 'action', 'formaction'):
                    cleaned = _CTRL_WS_RE.sub('', val).lower()
                    if cleaned.startswith(('javascript:', 'vbscript:', 'data:text/html')):
                        active_reasons.add('svg_dangerous_uri')
                    elif local_attr in ('href', 'src') and val:
                        raw_urls.append(val)
            if text_len < MAX_TEXT and local_tag in ('text', 'tspan', 'title', 'desc'):
                if elem.text and elem.text.strip():
                    piece = elem.text.strip()
                    text_chunks.append(piece)
                    text_len += len(piece) + 1
                if local_tag == 'tspan' and elem.tail and elem.tail.strip():
                    piece = elem.tail.strip()
                    text_chunks.append(piece)
                    text_len += len(piece) + 1
        link_hosts = _extract_http_hosts(raw_urls)
        if active_reasons:
            out: dict = {'status': 'active_content', 'active_reasons': sorted(active_reasons)}
            if link_hosts:
                out['link_hosts'] = link_hosts
            return out
        text = '\n'.join(text_chunks)[:MAX_TEXT]
        out = {'status': 'ok' if (text.strip() or link_hosts) else 'no_text', 'text': text}
        if link_hosts:
            out['link_hosts'] = link_hosts
        return out
    if kind == 'ics':
        raw = data.decode('utf-8', errors='replace')
        unfolded = re.sub(r'\r?\n[ \t]', '', raw)[:MAX_TEXT]
        if 'BEGIN:VCALENDAR' not in unfolded.upper():
            return {'status': 'invalid'}
        fields: list[str] = []
        url_sources: list[str] = []
        for line in unfolded.splitlines():
            split = _split_ics_line(line)
            if split is None:
                continue
            head, value = split
            prop_name = head.split(';', 1)[0].strip().upper()
            if prop_name not in _ICS_FIELDS:
                continue
            unescaped = _unescape_ics(value).strip()
            if unescaped:
                fields.append(unescaped)
                url_sources.append(unescaped)
            if 'http' in head.lower():
                url_sources.append(head)
        text = '\n'.join(fields)[:MAX_TEXT]
        link_hosts = _extract_http_hosts(url_sources)
        out = {'status': 'ok' if (text.strip() or link_hosts) else 'no_text', 'text': text}
        if link_hosts:
            out['link_hosts'] = link_hosts
        return out
    if kind not in ('docx', 'xlsx', 'pptx'):
        return {'status': 'unsupported'}
    import io
    import zipfile
    import xml.etree.ElementTree as ET
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        if (len(infos) > 1000 or sum(i.file_size for i in infos) > 16 * 1024 * 1024
                or len({i.filename for i in infos}) != len(infos)):
            return {'status': 'limit'}
        texts = []
        external_seen = False
        office_active_reasons: set[str] = set()
        office_targets: list[str] = []
        prefixes = {'docx': ('word/',), 'xlsx': ('xl/worksheets/', 'xl/sharedStrings'),
                    'pptx': ('ppt/slides/', 'ppt/notesSlides/')}
        office_xml_nodes = 0
        for info in infos:
            name = info.filename
            if (info.flag_bits & 1 or name.startswith('/') or '..' in name.split('/')
                    or info.file_size > 2 * 1024 * 1024):
                return {'status': 'unsupported'}
            if any(s in name.lower() for s in ('vbaproject', '/embeddings/', 'activex', 'externallinks')):
                office_active_reasons.add('office_active_part')
                continue
            if not name.endswith(('.xml', '.rels')):
                continue
            xml = z.read(info)
            # Disallow declarations in any encoding before ElementTree sees them.
            normalized = xml.replace(b'\x00', b'').upper()
            if b'<!DOCTYPE' in normalized or b'<!ENTITY' in normalized:
                office_active_reasons.add('office_xml_entity')
                continue
            try:
                root = ET.fromstring(xml)
            except ET.ParseError:
                if office_active_reasons:
                    continue
                raise
            if name.endswith('.rels'):
                for e in root.iter():
                    office_xml_nodes += 1
                    if office_xml_nodes > MAX_XML_NODES:
                        return {'status': 'limit'}
                    if e.get('TargetMode', '').lower() != 'external':
                        continue
                    external_seen = True
                    target = e.get('Target', '') or ''
                    rel_type = (e.get('Type', '') or '').strip().lower()
                    if target:
                        office_targets.append(target)
                        cleaned_target = _CTRL_WS_RE.sub('', target).lower()
                        if cleaned_target.startswith(_OFFICE_DANGEROUS_SCHEMES):
                            office_active_reasons.add('office_dangerous_target')
                    if any(rel_type.endswith(suffix) for suffix in _OFFICE_DANGEROUS_REL_SUFFIXES):
                        office_active_reasons.add('office_remote_template')
                continue
            if not office_active_reasons and name.startswith(prefixes[kind]):
                for e in root.iter():
                    office_xml_nodes += 1
                    if office_xml_nodes > MAX_XML_NODES:
                        return {'status': 'limit'}
                    if e.tag.rsplit('}', 1)[-1] in ('t', 'v') and e.text:
                        texts.append(e.text)
        link_hosts = _extract_http_hosts(office_targets)
        if office_active_reasons:
            out = {'status': 'active_content', 'active_reasons': sorted(office_active_reasons)}
            if link_hosts:
                out['link_hosts'] = link_hosts
            return out
        if external_seen:
            out = {'status': 'external_resource'}
            if link_hosts:
                out['link_hosts'] = link_hosts
            return out
        text = '\n'.join(texts)
        if len(text) > MAX_TEXT:
            return {'status': 'limit'}
        return {'status': 'ok' if text.strip() else 'no_text', 'text': text}


def main():
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024 * 1024, 384 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_NPROC, (16, 16))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    try:
        result = {'status': 'limit'} if len(data) > MAX_INPUT else extract(sys.argv[1], data)
    except Exception:
        result = {'status': 'invalid'}
    sys.stdout.write(json.dumps(result))


if __name__ == '__main__':
    main()
