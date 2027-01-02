"""Executed only inside attachment_text's empty-root, offline bubblewrap sandbox."""
import glob
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import time
from urllib.parse import urlparse

MAX_INPUT = 4 * 1024 * 1024
MAX_TEXT = 100_000
MAX_QR_PAGES = 3
MAX_QR_HOSTS = 10
MAX_OCR_PAGES = 2
MAX_OCR_TEXT = 8_000
MAX_OCR_EDGE = 2000
MAX_OCR_HOSTS = 10
OCR_TEXT_MIN_CHARS = 40
OCR_TIMEOUT_S = 12
OCR_TOTAL_TIMEOUT_S = 15
_ALLOWED_OCR_LANGS = ("eng", "nld", "deu", "fra")
MAX_LINK_HOSTS = 20
MAX_XML_NODES = 10_000
MAX_IMAGE_DIM = 4096
MAX_EMBEDDED_XML_BYTES = 512 * 1024
MAX_EMBEDDED_XML_FILES = 4
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}\\]+", re.IGNORECASE)
_CTRL_WS_RE = re.compile(r"[\x00-\x20\x7f]+")
_PDF_DELIMS = frozenset("()<>[]{}/%")
_PDF_WS = frozenset("\x00\t\n\x0c\r ")
_PDF_HEX_RE = re.compile(r"#([0-9A-Fa-f]{2})")
_PDF_REF_RE = re.compile(r"^(\d+)\s+\d+\s+R$")
_PDF_NUM_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$")
_PDF_DEST_MODES = frozenset(("/XYZ", "/Fit", "/FitH", "/FitV", "/FitR", "/FitB", "/FitBH", "/FitBV"))
_PDF_ALWAYS_ACTIVE = {
    "/JavaScript": "pdf_javascript",
    "/JS": "pdf_javascript",
    "/AA": "pdf_additional_action",
    "/Launch": "pdf_launch",
    "/RichMedia": "pdf_rich_media",
    "/RichMediaExecute": "pdf_rich_media",
    "/Rendition": "pdf_rich_media",
    "/XFA": "pdf_xfa",
    "/SubmitForm": "pdf_submit_form",
    "/ImportData": "pdf_submit_form",
    "/GoToR": "pdf_remote_goto",
    "/GoToE": "pdf_remote_goto",
    "/FileAttachment": "pdf_embedded_file_risky",
    "/RF": "pdf_embedded_file_risky",
    "/Collection": "pdf_embedded_file_risky",
}
_PDF_SAFE_XML_SUBTYPES = frozenset(("text/xml", "application/xml", "application/octet-stream"))
_PDF_XML_FORBIDDEN_TAGS = frozenset(
    ("script", "foreignobject", "iframe", "object", "embed", "svg", "html", "stylesheet")
)
_PDF_XML_FORBIDDEN_NS = frozenset((
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/2001/xinclude",
    "http://www.w3.org/1999/xsl/transform",
))
_PDF_RAW_NAME_RE = re.compile(rb"/[^\x00\t\n\x0c\r ()<>[\]{}/%]{4,60}")
_PDF_ALT_FILESPEC_KEYS = frozenset(("/DOS", "/Mac", "/Unix"))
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


_ATTACHMENT_URL_PAIRS = {")": "(", "]": "[", "}": "{"}
_ATTACHMENT_URL_TRAILING = ".,;:!?\"'>»”’\\`"


def _clean_url_token(raw: str) -> str:
    url = (raw or "").strip()
    while url:
        ch = url[-1]
        if ch in _ATTACHMENT_URL_TRAILING:
            url = url[:-1]
            continue
        opener = _ATTACHMENT_URL_PAIRS.get(ch)
        if opener and url.count(ch) > url.count(opener):
            url = url[:-1]
            continue
        break
    return url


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
            cand = _clean_url_token(raw)
            if not cand:
                continue
            try:
                parsed = urlparse(cand)
                raw_host = parsed.hostname
            except ValueError:
                continue
            if parsed.scheme.lower() not in ("http", "https"):
                continue
            host = (raw_host or "").strip().lower().rstrip(".")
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


def _qr_hosts_from_pixmap(pix, diagnostics=None) -> list[str]:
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
        if diagnostics is not None:
            diagnostics['qr_failed'] = True
        return []
    if pix.width <= 0 or pix.height <= 0 or pix.width > MAX_IMAGE_DIM or pix.height > MAX_IMAGE_DIM:
        if diagnostics is not None:
            diagnostics['qr_failed'] = True
        return []
    hosts: list[str] = []
    try:
        codes = zbar_decode((bytes(pix.samples), pix.width, pix.height), symbols=[ZBarSymbol.QRCODE])
    except Exception:
        if diagnostics is not None:
            diagnostics['qr_failed'] = True
        return []
    for code in codes:
        try:
            raw = (code.data or b"").decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        raw = _clean_url_token(raw)
        if not raw.lower().startswith(("http://", "https://")):
            continue
        try:
            host = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            continue
        if host and len(host) <= 253 and HOST_RE.fullmatch(host) and host not in hosts:
            hosts.append(host)
            if len(hosts) >= MAX_QR_HOSTS:
                break
    return hosts


def _find_tesseract() -> str:
    """Locate the system tesseract binary inside the read-only /usr mount."""
    if os.path.isfile("/usr/bin/tesseract") and os.access("/usr/bin/tesseract", os.X_OK):
        return "/usr/bin/tesseract"
    return shutil.which("tesseract") or ""


def _ocr_langs_and_tessdata() -> tuple[str, str]:
    """Detect installed subset of eng/nld/deu/fra traineddata without writing to disk."""
    candidates: list[str] = []
    env_prefix = (os.environ.get("TESSDATA_PREFIX") or "").strip()
    if env_prefix:
        candidates.append(env_prefix)
    candidates.extend(sorted(glob.glob("/usr/share/tesseract-ocr/*/tessdata"), reverse=True))
    candidates.append("/usr/share/tessdata")
    first_existing = ""
    raw_req = (os.environ.get("DOKIMASIA_OCR_LANGS") or "").strip()
    for directory in candidates:
        if not directory or not os.path.isdir(directory):
            continue
        if not first_existing:
            first_existing = directory
        found = [
            lang for lang in _ALLOWED_OCR_LANGS
            if os.path.isfile(os.path.join(directory, f"{lang}.traineddata"))
        ]
        if found:
            if raw_req:
                selected: list[str] = []
                for tok in re.split(r"[+,]", raw_req):
                    lang = tok.strip().lower()
                    if lang in found and lang not in selected:
                        selected.append(lang)
                if selected:
                    return "+".join(selected), directory
            return "+".join(found), directory
    return "eng", first_existing


def _normalize_ocr_text(raw: str) -> str:
    """Normalize OCR text lines and bound strictly to MAX_OCR_TEXT."""
    if not raw:
        return ""
    cleaned = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    lines = [ln for ln in lines if ln]
    return "\n".join(lines)[:MAX_OCR_TEXT]


def _ocr_pixmap(pix, *, timeout: float | None = None, status_out: dict | None = None) -> tuple[str, bool]:
    """Run offline Tesseract OCR on a PyMuPDF Pixmap via stdin/stdout pipes (zero temp files)."""
    def failed(reason):
        if status_out is not None:
            status_out['outcome'] = reason
            if reason in ('timeout', 'cpu_limit'):
                status_out['timed_out'] = True
        return "", False

    tess_bin = _find_tesseract()
    if not tess_bin:
        return failed('no_binary')
    if pix.width <= 0 or pix.height <= 0 or pix.width > MAX_IMAGE_DIM or pix.height > MAX_IMAGE_DIM:
        return failed('oversized')
    work_pix = pix
    max_dim = max(work_pix.width, work_pix.height)
    if max_dim > MAX_OCR_EDGE:
        factor = 0
        while (max_dim >> factor) > MAX_OCR_EDGE and factor < 6:
            factor += 1
        if factor > 0:
            try:
                import pymupdf
                scaled = pymupdf.Pixmap(pix)
                scaled.shrink(factor)
                work_pix = scaled
            except Exception:
                if hasattr(pix, "shrink"):
                    try:
                        pix.shrink(factor)
                    except Exception:
                        pass
    if status_out is not None:
        status_out.update(width=work_pix.width, height=work_pix.height)
    try:
        png_bytes = work_pix.tobytes("png")
    except Exception:
        return failed('render_err')
    if not png_bytes:
        return failed('render_err')
    langs, tessdata_dir = _ocr_langs_and_tessdata()
    if status_out is not None:
        status_out['ocr_langs'] = langs
    env = {"OMP_THREAD_LIMIT": "1"}
    if tessdata_dir:
        env["TESSDATA_PREFIX"] = tessdata_dir
    elif os.environ.get("TESSDATA_PREFIX"):
        env["TESSDATA_PREFIX"] = os.environ["TESSDATA_PREFIX"]
    if os.environ.get("LD_LIBRARY_PATH"):
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    eff_timeout = OCR_TIMEOUT_S if timeout is None else max(0.1, float(timeout))
    try:
        proc = subprocess.run(
            [tess_bin, "stdin", "stdout", "-l", langs, "--oem", "1", "--psm", "6"],
            input=png_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=eff_timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return failed('timeout')
    except OSError:
        return failed('no_binary')
    if proc.returncode != 0:
        return failed('cpu_limit' if proc.returncode in (-signal.SIGXCPU, 128 + signal.SIGXCPU) else 'rc_nonzero')
    raw = (proc.stdout or b"").decode("utf-8", errors="replace")
    return _normalize_ocr_text(raw), True


_ORIG_OCR_PIXMAP = _ocr_pixmap


def _call_ocr_pixmap(pix, *, timeout: float | None = None, status_out: dict | None = None) -> tuple[str, bool]:
    if _ocr_pixmap is _ORIG_OCR_PIXMAP:
        return _ocr_pixmap(pix, timeout=timeout, status_out=status_out)
    return _ocr_pixmap(pix)


def _elapsed_ms(start):
    return (time.perf_counter_ns() - start) // 1_000_000


def _page_metrics(diagnostics, number, started, pix=None, outcome='render_err'):
    page = dict(page_no=number, render_ms=_elapsed_ms(started), ocr_ms=0, ocr_chars=0, outcome=outcome)
    if pix is not None:
        page.update(width=pix.width, height=pix.height)
    diagnostics['pages'].append(page)
    return page


def _recognize(pix, page, timeout):
    """Keep transient OCR text out of the page metrics."""
    started = time.perf_counter_ns()
    status = {}
    try:
        text, used = _call_ocr_pixmap(pix, timeout=timeout, status_out=status)
        if used:
            page.update(ocr_chars=len(text), outcome='ok' if text else 'no_text')
        return text, used, bool(status.get('timed_out'))
    finally:
        page['ocr_ms'] = _elapsed_ms(started)
        for key in ('width', 'height', 'outcome', 'ocr_langs'):
            if key in status:
                page[key] = status[key]


def _pdf_decode_name(raw_name: str) -> str:
    """Decode PDF #XX hex escapes in a PDF name token (ISO 32000-1 §7.3.5)."""
    if "#" not in raw_name:
        return raw_name
    return _PDF_HEX_RE.sub(lambda m: chr(int(m.group(1), 16)), raw_name)


def _pdf_name_tokens(obj: str) -> tuple[list[str], bool]:
    """Extract decoded PDF /Name tokens outside strings and comments; flag malformed syntax."""
    tokens: list[str] = []
    n = len(obj)
    i = 0
    while i < n:
        ch = obj[i]
        if ch == "%":
            i += 1
            while i < n and obj[i] not in ("\n", "\r"):
                i += 1
        elif ch == "(":
            depth = 1
            i += 1
            while i < n and depth > 0:
                c = obj[i]
                if c == "\\":
                    i += 2
                elif c == "(":
                    depth += 1
                    i += 1
                elif c == ")":
                    depth -= 1
                    i += 1
                else:
                    i += 1
            if depth != 0:
                return tokens, True
        elif ch == "<":
            if i + 1 < n and obj[i + 1] == "<":
                i += 2
            else:
                i += 1
                while i < n and obj[i] != ">":
                    i += 1
                if i >= n:
                    return tokens, True
                i += 1
        elif ch == ">":
            i += 2 if (i + 1 < n and obj[i + 1] == ">") else 1
        elif ch == "/":
            start = i
            i += 1
            while i < n and obj[i] not in _PDF_WS and obj[i] not in _PDF_DELIMS:
                i += 1
            tokens.append("/" + _pdf_decode_name(obj[start + 1:i]))
        else:
            i += 1
    return tokens, False


def _is_benign_pdf_dest_array(raw: str) -> bool:
    """True only for an explicit PDF viewer destination array (e.g. [6 0 R /FitH null])."""
    s = raw.strip()
    if len(s) < 2 or not (s.startswith("[") and s.endswith("]")):
        return False
    inner = s[1:-1]
    if any(ch in inner for ch in "<>()[]{}%"):
        return False
    parts = inner.replace("/", " /").split()
    if len(parts) < 2:
        return False
    if len(parts) >= 4 and parts[0].isdigit() and parts[1].isdigit() and parts[2] == "R":
        idx = 3
    elif parts[0].isdigit():
        idx = 1
    else:
        return False
    if idx >= len(parts) or not parts[idx].startswith("/"):
        return False
    mode = "/" + _pdf_decode_name(parts[idx][1:])
    if mode not in _PDF_DEST_MODES:
        return False
    rest = parts[idx + 1:]
    if len(rest) > 4:
        return False
    return all(tok == "null" or _PDF_NUM_RE.fullmatch(tok) is not None for tok in rest)


def _parse_flat_goto_dict(raw: str) -> dict[str, str] | None:
    """Parse a flat PDF dictionary containing only /Type, /S, /D with simple values."""
    s = raw.strip()
    if len(s) < 4 or not (s.startswith("<<") and s.endswith(">>")):
        return None
    inner = s[2:-2]
    if any(ch in inner for ch in "<>()%"):
        return None
    parsed: dict[str, str] = {}
    n = len(inner)
    i = 0
    while i < n:
        while i < n and inner[i] in _PDF_WS:
            i += 1
        if i >= n:
            break
        if inner[i] != "/":
            return None
        k_start = i
        i += 1
        while i < n and inner[i] not in _PDF_WS and inner[i] not in _PDF_DELIMS:
            i += 1
        key = "/" + _pdf_decode_name(inner[k_start + 1:i])
        if key not in ("/Type", "/S", "/D") or key in parsed:
            return None
        while i < n and inner[i] in _PDF_WS:
            i += 1
        if i >= n:
            return None
        if inner[i] == "/":
            v_start = i
            i += 1
            while i < n and inner[i] not in _PDF_WS and inner[i] not in _PDF_DELIMS:
                i += 1
            parsed[key] = "/" + _pdf_decode_name(inner[v_start + 1:i])
        elif inner[i] == "[":
            v_start = i
            i += 1
            while i < n and inner[i] != "]":
                if inner[i] == "[":
                    return None
                i += 1
            if i >= n:
                return None
            i += 1
            parsed[key] = inner[v_start:i]
        else:
            v_start = i
            while i < n and inner[i] != "/":
                i += 1
            val = inner[v_start:i].strip()
            if not _PDF_REF_RE.fullmatch(val):
                return None
            parsed[key] = val
    return parsed


def _resolve_pdf_indirect(doc, val_type: str, val_str: str, *, max_hops: int = 3) -> tuple[str, str] | None:
    seen: set[int] = set()
    cur_type, cur_val = val_type, val_str
    while cur_type == "xref":
        m = _PDF_REF_RE.fullmatch(cur_val.strip())
        if not m or len(seen) >= max_hops:
            return None
        ref = int(m.group(1))
        if ref in seen or ref <= 0 or ref >= doc.xref_length():
            return None
        seen.add(ref)
        try:
            obj = doc.xref_object(ref).strip()
        except RuntimeError:
            return None
        if obj.startswith("["):
            return "array", obj
        if obj.startswith("<<"):
            return "dict", obj
        if obj == "null":
            return "null", "null"
        if _PDF_REF_RE.fullmatch(obj):
            cur_type, cur_val = "xref", obj
        else:
            return None
    return cur_type, cur_val


def _is_benign_pdf_open_action(doc, catalog_xref: int) -> bool:
    """Allow only viewer destination arrays or pure internal /GoTo actions (fail-closed)."""
    try:
        val_type, val_str = doc.xref_get_key(catalog_xref, "OpenAction")
    except RuntimeError:
        return False
    resolved = _resolve_pdf_indirect(doc, val_type, val_str, max_hops=3)
    if resolved is None:
        return False
    res_type, res_val = resolved
    if res_type == "array":
        return _is_benign_pdf_dest_array(res_val)
    if res_type == "dict":
        parsed = _parse_flat_goto_dict(res_val)
        if not parsed or parsed.get("/S") != "/GoTo" or "/D" not in parsed:
            return False
        if "/Type" in parsed and parsed["/Type"] != "/Action":
            return False
        dest = parsed["/D"]
        if dest.startswith("["):
            return _is_benign_pdf_dest_array(dest)
        d_res = _resolve_pdf_indirect(doc, "xref", dest, max_hops=2)
        return d_res is not None and d_res[0] == "array" and _is_benign_pdf_dest_array(d_res[1])
    return False


def _count_raw_open_action_tokens(doc, data: bytes) -> int:
    """Count decoded /OpenAction name tokens in raw PDF bytes plus compressed ObjStm streams."""
    def _count_in_bytes(buf: bytes) -> int:
        hits = 0
        for m in _PDF_RAW_NAME_RE.finditer(buf):
            raw = m.group(0)[1:].decode("latin-1")
            if _pdf_decode_name(raw) == "OpenAction":
                hits += 1
        return hits

    total = _count_in_bytes(data)
    scanned_stream_bytes = 0
    for xref in range(1, doc.xref_length()):
        try:
            if doc.xref_get_key(xref, "Type") != ("name", "/ObjStm"):
                continue
            stream = doc.xref_stream(xref)
        except RuntimeError:
            return 2  # fail closed
        if not stream:
            continue
        scanned_stream_bytes += len(stream)
        if scanned_stream_bytes > MAX_INPUT * 2:
            return 2  # fail closed on stream expansion
        total += _count_in_bytes(stream)
    return total


def _parse_flat_ef_dict(raw: str) -> int | None:
    """Parse an /EF dict allowing only /F and /UF pointing to the exact same stream xref."""
    s = raw.strip()
    if len(s) < 4 or not (s.startswith("<<") and s.endswith(">>")):
        return None
    inner = s[2:-2]
    if any(ch in inner for ch in "<>()[]%"):
        return None
    parsed: dict[str, int] = {}
    n = len(inner)
    i = 0
    while i < n:
        while i < n and inner[i] in _PDF_WS:
            i += 1
        if i >= n:
            break
        if inner[i] != "/":
            return None
        k_start = i
        i += 1
        while i < n and inner[i] not in _PDF_WS and inner[i] not in _PDF_DELIMS:
            i += 1
        key = "/" + _pdf_decode_name(inner[k_start + 1:i])
        if key not in ("/F", "/UF") or key in parsed:
            return None
        while i < n and inner[i] in _PDF_WS:
            i += 1
        if i >= n:
            return None
        v_start = i
        while i < n and inner[i] != "/":
            i += 1
        val = inner[v_start:i].strip()
        m = _PDF_REF_RE.fullmatch(val)
        if not m:
            return None
        parsed[key] = int(m.group(1))
    if not parsed:
        return None
    refs = set(parsed.values())
    if len(refs) != 1:
        return None
    return next(iter(refs))


def _extract_ef_values(obj: str) -> list[tuple[str, str]] | None:
    """Locate every /EF value (inline <<...>> or indirect N 0 R) outside strings/comments."""
    values: list[tuple[str, str]] = []
    n = len(obj)
    i = 0
    while i < n:
        ch = obj[i]
        if ch == "%":
            i += 1
            while i < n and obj[i] not in ("\n", "\r"):
                i += 1
        elif ch == "(":
            depth = 1
            i += 1
            while i < n and depth > 0:
                c = obj[i]
                if c == "\\":
                    i += 2
                elif c == "(":
                    depth += 1
                    i += 1
                elif c == ")":
                    depth -= 1
                    i += 1
                else:
                    i += 1
            if depth != 0:
                return None
        elif ch == "<":
            if i + 1 < n and obj[i + 1] == "<":
                i += 2
            else:
                i += 1
                while i < n and obj[i] != ">":
                    i += 1
                if i >= n:
                    return None
                i += 1
        elif ch == ">":
            i += 2 if (i + 1 < n and obj[i + 1] == ">") else 1
        elif ch == "/":
            start = i
            i += 1
            while i < n and obj[i] not in _PDF_WS and obj[i] not in _PDF_DELIMS:
                i += 1
            name = "/" + _pdf_decode_name(obj[start + 1:i])
            if name != "/EF":
                continue
            while i < n and obj[i] in _PDF_WS:
                i += 1
            if i >= n:
                return None
            if i + 1 < n and obj[i:i + 2] == "<<":
                d_start = i
                i += 2
                depth = 1
                while i < n and depth > 0:
                    if i + 1 < n and obj[i:i + 2] == "<<":
                        return None  # nested dict inside /EF -> fail closed
                    if i + 1 < n and obj[i:i + 2] == ">>":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                if depth != 0:
                    return None
                values.append(("dict", obj[d_start:i]))
            else:
                r_start = i
                while i < n and obj[i] not in "/<>()[]%":
                    i += 1
                ref_str = obj[r_start:i].strip()
                if not _PDF_REF_RE.fullmatch(ref_str):
                    return None
                values.append(("xref", ref_str))
        else:
            i += 1
    return values


def _parse_af_refs(doc, xref: int) -> set[int] | None:
    """Resolve /AF [ N 0 R ... ] on a catalog/page xref to its target Filespec xrefs."""
    try:
        val_type, val_str = doc.xref_get_key(xref, "AF")
    except RuntimeError:
        return None
    resolved = _resolve_pdf_indirect(doc, val_type, val_str, max_hops=2)
    if resolved is None or resolved[0] != "array":
        return None
    s = resolved[1].strip()
    if len(s) < 2 or not (s.startswith("[") and s.endswith("]")):
        return None
    inner = s[1:-1].strip()
    if any(ch in inner for ch in "<>()[]/%"):
        return None
    parts = inner.split()
    if not parts or len(parts) % 3 != 0:
        return None
    refs: set[int] = set()
    for j in range(0, len(parts), 3):
        if not (parts[j].isdigit() and parts[j + 1].isdigit() and parts[j + 2] == "R"):
            return None
        refs.add(int(parts[j]))
    return refs


def _is_benign_xml_bytes(raw) -> bool:
    """Validate embedded XML bytes: bounded, well-formed, no XXE/PI/XSLT/XInclude/HTML/SVG/scripts."""
    import xml.etree.ElementTree as ET

    if not isinstance(raw, (bytes, bytearray)) or not raw or len(raw) > MAX_EMBEDDED_XML_BYTES:
        return False
    normalized = bytes(raw).replace(b"\x00", b"")
    stripped = normalized.lstrip(b"\xef\xbb\xbf \t\r\n")
    upper = stripped.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        return False
    # Allow at most a single leading <?xml ...?> declaration; reject <?xml-stylesheet?> and all other PIs.
    body_upper = upper
    if body_upper.startswith(b"<?XML") and len(body_upper) > 5 and body_upper[5:6] in (b" ", b"\t", b"\r", b"\n"):
        end_pi = body_upper.find(b"?>")
        if end_pi < 0:
            return False
        body_upper = body_upper[end_pi + 2:]
    if b"<?" in body_upper:
        return False
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return False
    nodes = 0
    for elem in root.iter():
        nodes += 1
        if nodes > MAX_XML_NODES:
            return False
        tag = elem.tag if isinstance(elem.tag, str) else ""
        if tag.startswith("{") and "}" in tag:
            ns, local = tag[1:].split("}", 1)
            if ns.lower() in _PDF_XML_FORBIDDEN_NS:
                return False
        else:
            local = tag
        if local.lower() in _PDF_XML_FORBIDDEN_TAGS:
            return False
        for attr_name, attr_val in elem.attrib.items():
            if not isinstance(attr_name, str):
                continue
            local_attr = attr_name.rsplit("}", 1)[-1].rsplit(":", 1)[-1].lower()
            if local_attr.startswith("on"):
                return False
            if isinstance(attr_val, str):
                cleaned = _CTRL_WS_RE.sub("", attr_val).lower()
                if cleaned.startswith(("javascript:", "vbscript:", "data:")):
                    return False
    return True


def _strip_pdf_stream_bodies(text: str) -> str | None:
    """Remove binary stream...endstream payloads outside strings/comments; fail closed if unclosed."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "%":
            start = i
            i += 1
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            out.append(text[start:i])
        elif ch == "(":
            start = i
            depth = 1
            i += 1
            while i < n and depth > 0:
                c = text[i]
                if c == "\\":
                    i += 2
                elif c == "(":
                    depth += 1
                    i += 1
                elif c == ")":
                    depth -= 1
                    i += 1
                else:
                    i += 1
            if depth != 0:
                return None
            out.append(text[start:i])
        elif ch == "<":
            if i + 1 < n and text[i + 1] == "<":
                out.append("<<")
                i += 2
            else:
                start = i
                i += 1
                while i < n and text[i] != ">":
                    i += 1
                if i >= n:
                    return None
                i += 1
                out.append(text[start:i])
        elif (ch == "s" and text.startswith("stream", i)
              and (i == 0 or text[i - 1] in _PDF_WS or text[i - 1] == ">")):
            after = i + 6
            if after < n and text[after:after + 2] == "\r\n":
                body_start = after + 2
            elif after < n and text[after] == "\n":
                body_start = after + 1
            else:
                out.append(ch)
                i += 1
                continue
            end_idx = text.find("endstream", body_start)
            if end_idx < 0:
                return None
            out.append(" ")
            i = end_idx + 9
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _raw_indirect_obj_body(stripped_raw: str, objstms: list[tuple[str, int]], xref: int) -> str | None:
    """Find a unique raw indirect object body for `xref` in stripped PDF text (or ObjStm)."""
    pat = re.compile(rf"(?:^|[\s\r\n]){xref}\s+\d+\s+obj\b(.*?)\bendobj\b", re.DOTALL)
    matches = [m.group(1).strip() for m in pat.finditer(stripped_raw)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        return None
    found: list[str] = []
    for stm_text, first_off in objstms:
        if first_off <= 0 or first_off > len(stm_text):
            continue
        hdr = stm_text[:first_off].split()
        if len(hdr) < 2 or len(hdr) % 2 != 0 or not all(p.isdigit() for p in hdr):
            continue
        pairs = [(int(hdr[j]), int(hdr[j + 1])) for j in range(0, len(hdr), 2)]
        for idx, (num, rel_off) in enumerate(pairs):
            if num == xref:
                start = first_off + rel_off
                end = first_off + pairs[idx + 1][1] if idx + 1 < len(pairs) else len(stm_text)
                if 0 <= start <= end <= len(stm_text):
                    found.append(stm_text[start:end].strip())
    return found[0] if len(found) == 1 else None


def _verify_raw_ef_integrity(doc, data: bytes, expected_count: int, expected_streams: set[int]) -> bool:
    """Guard against MuPDF last-key-wins deduplication on raw /EF, /F, /UF, and /Subtype keys."""
    stripped_raw = _strip_pdf_stream_bodies(data.decode("latin-1"))
    if stripped_raw is None:
        return False
    objstms: list[tuple[str, int]] = []
    scanned_stream_bytes = 0
    for xref in range(1, doc.xref_length()):
        try:
            if doc.xref_get_key(xref, "Type") != ("name", "/ObjStm"):
                continue
            first_type, first_val = doc.xref_get_key(xref, "First")
            stream = doc.xref_stream(xref)
        except RuntimeError:
            return False
        if not stream:
            continue
        if first_type != "int" or not first_val.isdigit():
            return False
        scanned_stream_bytes += len(stream)
        if scanned_stream_bytes > MAX_INPUT * 2:
            return False
        objstms.append((stream.decode("latin-1"), int(first_val)))

    raw_ef_values: list[tuple[str, str]] = []
    for buf in (stripped_raw, *(s for s, _ in objstms)):
        vals = _extract_ef_values(buf)
        if vals is None:
            return False
        raw_ef_values.extend(vals)
    if len(raw_ef_values) != expected_count:
        return False
    for vtype, vstr in raw_ef_values:
        if vtype == "dict":
            s_xref = _parse_flat_ef_dict(vstr)
            if s_xref is None or s_xref not in expected_streams:
                return False
        elif vtype == "xref":
            m = _PDF_REF_RE.fullmatch(vstr.strip())
            if not m:
                return False
            raw_body = _raw_indirect_obj_body(stripped_raw, objstms, int(m.group(1)))
            if raw_body is None:
                return False
            s_xref = _parse_flat_ef_dict(raw_body)
            if s_xref is None or s_xref not in expected_streams:
                return False
        else:
            return False
    # Verify raw embedded stream dicts do not smuggle duplicate /Subtype keys.
    for s_xref in expected_streams:
        raw_stream_dict = _raw_indirect_obj_body(stripped_raw, [], s_xref)
        if raw_stream_dict is None:
            return False
        s_toks, s_malf = _pdf_name_tokens(raw_stream_dict)
        if s_malf or s_toks.count("/Subtype") > 1:
            return False
    return True


def _is_benign_pdf_embedded_xml(
    doc,
    data: bytes,
    emb_stream_xrefs: set[int],
    ef_stream_xrefs: set[int],
    ef_owner_xrefs: set[int],
    ef_entry_count: int,
    af_target_xrefs: set[int],
    ef_or_af_failed: bool,
) -> bool:
    """Allow only bounded, well-formed, non-active XML attachments (e.g. ZUGFeRD/Factur-X e-invoices)."""
    if ef_or_af_failed:
        return False
    try:
        count = doc.embfile_count()
    except Exception:
        return False
    if count < 1 or count > MAX_EMBEDDED_XML_FILES:
        return False
    if ef_entry_count != count or len(ef_stream_xrefs) != count:
        return False
    if not emb_stream_xrefs.issubset(ef_stream_xrefs):
        return False
    if not af_target_xrefs.issubset(ef_owner_xrefs):
        return False
    if not _verify_raw_ef_integrity(doc, data, count, ef_stream_xrefs):
        return False
    for s_xref in ef_stream_xrefs:
        if s_xref <= 0 or s_xref >= doc.xref_length():
            return False
        try:
            st_type, st_val = doc.xref_get_key(s_xref, "Subtype")
        except RuntimeError:
            return False
        if st_type != "null":
            if st_type != "name":
                return False
            subtype = _pdf_decode_name(st_val.lstrip("/")).lower()
            if subtype not in _PDF_SAFE_XML_SUBTYPES:
                return False
        try:
            stream_bytes = doc.xref_stream(s_xref)
        except Exception:
            return False
        if not _is_benign_xml_bytes(stream_bytes):
            return False
    for idx in range(count):
        try:
            info = doc.embfile_info(idx)
        except Exception:
            return False
        if not isinstance(info, dict):
            return False
        names = [
            str(info.get(k) or "").strip()
            for k in ("name", "filename", "ufilename")
            if info.get(k)
        ]
        if not names or any(not nm.lower().endswith(".xml") or "\x00" in nm for nm in names):
            return False
        declared_size = info.get("size")
        if isinstance(declared_size, int) and declared_size > MAX_EMBEDDED_XML_BYTES:
            return False
        try:
            raw = doc.embfile_get(idx)
        except Exception:
            return False
        if not _is_benign_xml_bytes(raw):
            return False
    return True


def _scan_pdf_active_content(doc, data: bytes) -> tuple[list[str], bool]:
    """Inspect all PDF xrefs structurally for active/weaponized objects (fail-closed).

    Returns (active_reasons, broken_xref_table). Syntax/parse errors fail closed as
    `pdf_malformed_object`; missing xref table entries mark `broken_xref_table=True`
    so the caller never treats an unreadable PDF as clean.
    """
    reasons: set[str] = set()
    broken_xref_table = False
    cat = doc.pdf_catalog()
    has_embedded_hint = False
    emb_stream_xrefs: set[int] = set()
    ef_stream_xrefs: set[int] = set()
    ef_owner_xrefs: set[int] = set()
    ef_entry_count = 0
    af_target_xrefs: set[int] = set()
    ef_or_af_failed = False
    open_action_seen = False

    for xref in range(1, doc.xref_length()):
        try:
            obj = doc.xref_object(xref)
        except RuntimeError as exc:
            if "cannot find object in xref" in str(exc).lower():
                broken_xref_table = True
            else:
                reasons.add("pdf_malformed_object")
            continue
        tokens, malformed = _pdf_name_tokens(obj)
        if malformed:
            reasons.add("pdf_malformed_object")
        token_set = set(tokens)
        for tok, reason in _PDF_ALWAYS_ACTIVE.items():
            if tok in token_set:
                reasons.add(reason)
        if "/OpenAction" in token_set:
            open_action_seen = True
            try:
                keys = doc.xref_get_keys(xref)
            except RuntimeError:
                keys = ()
            if (xref != cat or "OpenAction" not in keys or tokens.count("/OpenAction") != 1
                    or not _is_benign_pdf_open_action(doc, cat)):
                reasons.add("pdf_open_action_active")
        if "/EmbeddedFile" in token_set:
            has_embedded_hint = True
            emb_stream_xrefs.add(xref)
        if "/EmbeddedFiles" in token_set:
            has_embedded_hint = True
        if "/EF" in token_set:
            has_embedded_hint = True
            if token_set & _PDF_ALT_FILESPEC_KEYS:
                ef_or_af_failed = True
            ef_vals = _extract_ef_values(obj)
            if not ef_vals:
                ef_or_af_failed = True
            else:
                ef_entry_count += len(ef_vals)
                for vtype, vstr in ef_vals:
                    resolved = _resolve_pdf_indirect(doc, vtype, vstr, max_hops=2)
                    if resolved is None or resolved[0] != "dict":
                        ef_or_af_failed = True
                        continue
                    s_xref = _parse_flat_ef_dict(resolved[1])
                    if s_xref is None:
                        ef_or_af_failed = True
                    else:
                        ef_stream_xrefs.add(s_xref)
                        ef_owner_xrefs.add(xref)
        if "/AF" in token_set:
            has_embedded_hint = True
            try:
                af_keys = doc.xref_get_keys(xref)
            except RuntimeError:
                af_keys = ()
            if "AF" not in af_keys or tokens.count("/AF") != 1:
                ef_or_af_failed = True
            else:
                parsed_af = _parse_af_refs(doc, xref)
                if parsed_af is None:
                    ef_or_af_failed = True
                else:
                    af_target_xrefs.update(parsed_af)

    if open_action_seen and "pdf_open_action_active" not in reasons:
        if _count_raw_open_action_tokens(doc, data) != 1:
            reasons.add("pdf_open_action_active")

    try:
        emb_count = doc.embfile_count()
    except Exception:
        emb_count = 0
        reasons.add("pdf_embedded_file_risky")
    if has_embedded_hint or emb_count > 0:
        if not _is_benign_pdf_embedded_xml(
            doc, data, emb_stream_xrefs, ef_stream_xrefs, ef_owner_xrefs,
            ef_entry_count, af_target_xrefs, ef_or_af_failed,
        ):
            reasons.add("pdf_embedded_file_risky")
    return sorted(reasons), broken_xref_table


def _page_dpi(width, height):
    """Preserve native 150 DPI for ordinary pages and bound large surfaces before rendering."""
    longest = max(width, height)
    return min(150, int(MAX_IMAGE_DIM * 72 / longest)) if 0 < longest < float('inf') else 0


def extract(kind, data, *, diagnostics=None):
    if diagnostics is None:
        diagnostics = {}
    diagnostics.update(pages=[], qr_failed=False, links_failed=False)
    if len(data) > MAX_INPUT:
        return {'status': 'limit'}
    if kind in ('png', 'jpeg'):
        import pymupdf
        with pymupdf.open(stream=data, filetype=kind) as doc:
            if doc.page_count < 1:
                return {'status': 'invalid'}
            page = doc[0]
            rect = page.rect
            started = time.perf_counter_ns()
            if rect.width > MAX_IMAGE_DIM or rect.height > MAX_IMAGE_DIM:
                _page_metrics(diagnostics, 1, started, outcome='oversized')
                return {'status': 'limit'}
            try:
                pix = page.get_pixmap(colorspace=pymupdf.csGRAY, alpha=False)
                ocr_pix = pix
                if max(rect.width, rect.height) > MAX_OCR_EDGE:
                    scale = MAX_OCR_EDGE / max(rect.width, rect.height)
                    ocr_pix = page.get_pixmap(
                        matrix=pymupdf.Matrix(scale, scale),
                        colorspace=pymupdf.csGRAY,
                        alpha=False,
                    )
            except Exception:
                _page_metrics(diagnostics, 1, started)
                raise
            ocr_status = _page_metrics(diagnostics, 1, started, ocr_pix)
            qr_hosts = _qr_hosts_from_pixmap(pix, diagnostics)
            ocr_text, ocr_used, ocr_timed_out = _recognize(ocr_pix, ocr_status, OCR_TIMEOUT_S)
            ocr_hosts = _extract_http_hosts(ocr_text)[:MAX_OCR_HOSTS] if ocr_text else []
            out = {'status': 'ok', 'text': '', 'qr_hosts': qr_hosts, 'ocr_used': bool(ocr_used)}
            if ocr_text:
                out['ocr_text'] = ocr_text
            if ocr_hosts:
                out['ocr_hosts'] = ocr_hosts
            if ocr_timed_out:
                out['ocr_timed_out'] = True
            return out
    if kind == 'pdf':
        import pymupdf
        with pymupdf.open(stream=data, filetype='pdf') as doc:
            if doc.needs_pass:
                return {'status': 'encrypted'}
            if doc.page_count > 100 or doc.xref_length() > 50_000:
                return {'status': 'limit'}
            # No JS engine, attachment opening, link traversal or URL resolution.
            # Refuse active/embedded content rather than interpreting its text as safe.
            active_reasons, broken_xref_table = _scan_pdf_active_content(doc, data)
            if active_reasons:
                return {'status': 'active_content', 'active_reasons': active_reasons}
            if broken_xref_table:
                return {'status': 'invalid'}
            chunks = []; size = 0; qr_hosts: list[str] = []
            link_hosts_set: set[str] = set()
            ocr_chunks: list[str] = []
            ocr_len = 0
            ocr_used = False
            ocr_timed_out = False
            ocr_deadline: float | None = None
            for idx, page in enumerate(doc):
                text = page.get_text()
                size += len(text) + int(bool(chunks))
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
                        diagnostics['links_failed'] = True
                need_qr = idx < MAX_QR_PAGES and len(qr_hosts) < MAX_QR_HOSTS
                stripped_page_text = text.strip()
                has_images = False
                if idx < MAX_OCR_PAGES and ocr_len < MAX_OCR_TEXT and len(stripped_page_text) < OCR_TEXT_MIN_CHARS:
                    if not stripped_page_text:
                        has_images = True
                    else:
                        started = time.perf_counter_ns()
                        try:
                            has_images = bool(page.get_images())
                        except Exception:
                            _page_metrics(diagnostics, idx + 1, started)
                            has_images = False
                need_ocr = (
                    idx < MAX_OCR_PAGES
                    and ocr_len < MAX_OCR_TEXT
                    and len(stripped_page_text) < OCR_TEXT_MIN_CHARS
                    and has_images
                )
                if need_qr or need_ocr:
                    started = time.perf_counter_ns()
                    dpi = None
                    try:
                        dpi = _page_dpi(page.rect.width, page.rect.height)
                        pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csGRAY, alpha=False) if dpi else None
                    except Exception:
                        pix = None
                    if need_ocr:
                        page_status = _page_metrics(diagnostics, idx + 1, started, pix,
                                                    'oversized' if dpi == 0 else 'render_err')
                    if need_qr and pix is None:
                        diagnostics['qr_failed'] = True
                    if pix is not None:
                        if need_qr:
                            try:
                                for h in _qr_hosts_from_pixmap(pix, diagnostics):
                                    if h not in qr_hosts and len(qr_hosts) < MAX_QR_HOSTS:
                                        qr_hosts.append(h)
                            except Exception:
                                diagnostics['qr_failed'] = True
                        if need_ocr:
                            if ocr_deadline is None:
                                ocr_deadline = time.monotonic() + OCR_TOTAL_TIMEOUT_S
                            remaining = ocr_deadline - time.monotonic()
                            if remaining <= 0.5:
                                page_status['outcome'] = 'timeout'
                                ocr_timed_out = True
                            else:
                                try:
                                    page_ocr, page_ocr_used, page_timed_out = _recognize(
                                        pix, page_status, min(OCR_TIMEOUT_S, remaining),
                                    )
                                    if page_timed_out:
                                        ocr_timed_out = True
                                    if page_ocr_used:
                                        ocr_used = True
                                    if page_ocr:
                                        remaining_chars = MAX_OCR_TEXT - ocr_len
                                        if remaining_chars > 0:
                                            piece = page_ocr[:remaining_chars]
                                            ocr_chunks.append(piece)
                                            ocr_len += len(piece) + 1
                                except Exception:
                                    pass
            text = '\n'.join(chunks)
            ocr_text = '\n'.join(ocr_chunks)[:MAX_OCR_TEXT].strip()
            ocr_hosts = _extract_http_hosts(ocr_text)[:MAX_OCR_HOSTS] if ocr_text else []
            link_hosts = sorted(link_hosts_set)[:MAX_LINK_HOSTS]
            has_content = bool(text.strip() or ocr_text or qr_hosts or link_hosts)
            status = 'ok' if has_content else ('timeout' if ocr_timed_out else 'no_text')
            out = {
                'status': status,
                'text': '' if status == 'timeout' else text,
            }
            if qr_hosts:
                out['qr_hosts'] = qr_hosts
            if link_hosts:
                out['link_hosts'] = link_hosts
            if ocr_text:
                out['ocr_text'] = ocr_text
            if ocr_hosts:
                out['ocr_hosts'] = ocr_hosts
            if ocr_used:
                out['ocr_used'] = True
            if ocr_timed_out:
                out['ocr_timed_out'] = True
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
    resource.setrlimit(resource.RLIMIT_AS, (448 * 1024 * 1024, 448 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_NPROC, (16, 16))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    diagnostics = {}
    try:
        result = {'status': 'limit'} if len(data) > MAX_INPUT else extract(sys.argv[1], data, diagnostics=diagnostics)
    except Exception:
        result = {'status': 'invalid'}
    # This file is the only project module mounted inside bwrap. The optional
    # record shares the existing stdout byte limit and never displaces evidence.
    output = json.dumps(result)
    extra = json.dumps(diagnostics)
    if diagnostics and len(extra) <= 1024 and len(output) + 1 + len(extra) <= 650_000:
        output += '\x1e' + extra
    sys.stdout.write(output)


if __name__ == '__main__':
    main()
