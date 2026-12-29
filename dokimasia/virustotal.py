"""Read-only reputation at a pinned VT endpoint; never visit mail links.

Domain-only operation deliberately sends no URL path/query/credentials at all.
Cache stores facts, never a mailbox's trust decision. Quota is shared by all daemons.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone, timedelta
import hashlib
import ipaddress
import json
import logging
import os
import re
import time
import threading
import queue
import subprocess
import sys
from pathlib import Path
import urllib.error
import urllib.request
from urllib.parse import unquote, urlsplit, urlunsplit

from contextlib import contextmanager, suppress
import secrets
from . import fp_domains
from .features import (
    SHORTENERS,
    _matches_abused_saas,
    clean_extracted_url,
    extract_links,
    is_shared_mailbox_domain,
    registrable_domain,
    safe_url_hostname,
)

log = logging.getLogger('dokimasia.virustotal')
BASE = 'https://www.virustotal.com/api/v3/'
HOST_TTL = 7 * 86400
URL_TTL = 86400
MAX_HOSTS = 3
MAX_CANDIDATE_HOSTS = 12
MAX_LIVE_HOSTS = 3
MAX_MAIL_LIVE_HOSTS = 10
PACED_MIN_INTERVAL_S = 16.0
PACED_MINUTE_RESERVE = 1
DEFERRED_LEASE_SECONDS = 120
DEFERRED_MAX_ATTEMPTS = 3
DEFERRED_TTL_HOURS = 24
DEFERRED_POLL_SECONDS = 5.0
DEFERRED_BACKOFF_BASE_S = 30.0
PRIORITY_MISMATCH = 0
PRIORITY_SHORTENER = 1
PRIORITY_QR_OCR_ATT = 2
PRIORITY_NOVEL = 3
PRIORITY_FAMILIAR = 4
PRIORITY_TRACKER = 5
TIMEOUT = 2.0
_POOL = ThreadPoolExecutor(max_workers=MAX_LIVE_HOSTS, thread_name_prefix='vt-get')
_SLOTS = threading.BoundedSemaphore(MAX_LIVE_HOSTS)
_LATE_QUOTA = queue.SimpleQueue()


def _late_result(future, stamp):
    # Never share a ledger connection with transport threads. Preserve late 429
    # before another mailbox can make its next request.
    if not future.cancelled():
        try:
            if future.result().get('status') == 'quota':
                _LATE_QUOTA.put(stamp)
        except Exception:
            pass


def _submit(host, key):
    # Caller has acquired a transport slot BEFORE reserving any quota.
    try:
        future = _POOL.submit(fetch, host, key)
    except BaseException:
        _SLOTS.release()
        raise
    future.add_done_callback(lambda _: _SLOTS.release())
    return future


def public_host(value):
    try:
        host = (urlsplit(value).hostname or '').rstrip('.').encode('idna').decode().lower()
        try:
            ipaddress.ip_address(host)
            return ''  # no IP/private-address disclosure, and /domains is not an IP API
        except ValueError:
            pass
        if len(host) > 253 or '.' not in host or host.endswith(('.local', '.internal', '.localhost', '.test', '.invalid')):
            return ''
        if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in host.split('.')):
            return ''
        return host
    except (ValueError, UnicodeError):
        return ''


def normalized_url(value):
    """Offline utility only: strip query, fragment, userinfo and nondefault port.

    Runtime prefers domains; it never transmits even the normalized path.
    """
    host = public_host(value)
    parts = urlsplit(value)
    if not host or parts.scheme.lower() not in ('http', 'https'):
        raise ValueError('not a public HTTP URL')
    return urlunsplit((parts.scheme.lower(), host, parts.path or '/', '', ''))


def request_url(value, *, kind='domain'):
    """Construct the ACTUAL outbound URL. No mail URL is a network destination."""
    if kind == 'url':
        token = hashlib.sha256(normalized_url(value).encode()).hexdigest()
        return BASE + 'urls/' + token
    if kind != 'domain':
        raise ValueError('unsupported reputation kind')
    host = public_host('https://' + value)
    if not host or host != value:
        raise ValueError('expected canonical public host')
    return BASE + 'domains/' + host


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # never forward the key or follow an attacker-controlled response


def fetch(host, api_key):
    """Hard wall-clock bound, including DNS/TLS/slow reads. Kill and reap child.

    Key travels via private stdin, never argv, logs or the child's environment.
    A thread-only socket timeout cannot terminate DNS or a trickling HTTP body.
    """
    code = ('import sys,json; sys.path.insert(0,sys.argv[1]); '
            'from dokimasia.virustotal import _fetch_http; '
            'v=json.load(sys.stdin); print(json.dumps(_fetch_http(v["host"],v["key"])))')
    # Give the isolated HTTPS client only its route and certificate trust.
    # Do not inherit provider, mailbox or database credentials.
    env = {'PATH': os.defpath, 'PYTHONDONTWRITEBYTECODE': '1'}
    for name in ('HTTPS_PROXY', 'https_proxy', 'SSL_CERT_FILE', 'SSL_CERT_DIR'):
        if name in os.environ:
            env[name] = os.environ[name]
    try:
        result = subprocess.run([sys.executable, '-I', '-c', code, str(Path(__file__).resolve().parent.parent)],
                                input=json.dumps({'host': host, 'key': api_key}), text=True,
                                capture_output=True, timeout=1.8,
                                env=env)
        if result.returncode:
            return {'host': host, 'status': 'api_error'}
        return json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        return {'host': host, 'status': 'timeout'}
    except (OSError, ValueError):
        return {'host': host, 'status': 'api_error'}


def _fetch_http(host, api_key):
    req = urllib.request.Request(request_url(host), headers={'x-apikey': api_key}, method='GET')
    try:
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(req, timeout=TIMEOUT) as response:
            raw = response.read(131073)
        if len(raw) > 131072:
            return {'host': host, 'status': 'invalid'}
        obj = json.loads(raw)
        stats = obj['data']['attributes']['last_analysis_stats']
        if not isinstance(stats, dict) or not stats or any(type(n) is not int or n < 0 for n in stats.values()):
            raise ValueError('invalid stats')
        if sum(stats.values()) == 0:
            return {'host': host, 'status': 'unknown'}
        return {'host': host, 'status': 'ok', 'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0), 'total': sum(stats.values())}
    except urllib.error.HTTPError as exc:
        return {'host': host, 'status': 'quota' if exc.code == 429 else
                'unknown' if exc.code == 404 else 'api_error'}
    except (TimeoutError, OSError):
        return {'host': host, 'status': 'timeout'}
    except (ValueError, KeyError, TypeError):
        return {'host': host, 'status': 'invalid'}


def windows(now):
    dt = datetime.fromtimestamp(now, timezone.utc)
    tomorrow = dt.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    month = (dt.replace(day=28, hour=0, minute=0, second=0, microsecond=0) + timedelta(days=4)).replace(day=1)
    return [(f'minute:{int(now // 60)}', 4, (int(now // 60) + 1) * 60),
            (f'day:{dt:%Y-%m-%d}', 500, tomorrow.timestamp()),
            (f'month:{dt:%Y-%m}', 15500, month.timestamp())]


def _canonical_host(value: str) -> str:
    raw = str(value or '').strip()
    if not raw:
        return ''
    if raw.startswith('//'):
        return public_host('https:' + raw)
    return public_host(raw if '://' in raw else 'https://' + raw)


def _is_own_domain(host: str, own_domain: str) -> bool:
    own = str(own_domain or '').strip('.').lower()
    return bool(own and (host == own or host.endswith('.' + own)))


def _normalize_hosts(values) -> tuple[set[str], set[str]]:
    """Return (exact_hosts, registrable_domains) from a collection of hosts/domains/URLs."""
    exact: set[str] = set()
    regs: set[str] = set()
    for raw in values or ():
        h = _canonical_host(raw)
        if not h:
            continue
        exact.add(h)
        reg = registrable_domain(h)
        if reg:
            regs.add(reg)
    return exact, regs


def _unwrapped_destinations(href: str, *, mixed_case: bool = False) -> list[str]:
    decoded = href
    for _ in range(2):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    own = safe_url_hostname(href)
    hosts: list[str] = []
    for m in re.finditer(r"https?://([^/\s?#'\"<>\\]+)", decoded, re.I if mixed_case else 0):
        auth_part = clean_extracted_url(m.group(1))
        host = safe_url_hostname('https://' + auth_part)
        if host and host != own and host not in hosts:
            hosts.append(host)
    return hosts


def extract_mismatch_hosts(
    links,
    *,
    sender_domain: str = '',
    approved_tracker_hosts=(),
) -> list[str]:
    """Deterministically identify link href hosts whose visible URL-shaped anchor mismatches the destination.

    Known or explicitly approved click-trackers wrapping the sender's own registrable domain without
    a conflicting unwrapped target stay classified as trackers (Priority 5), not mismatches (Priority 0).
    """
    sender_reg = registrable_domain(str(sender_domain or '').strip('.').lower()) if sender_domain else ''
    approved_exact, _ = _normalize_hosts(approved_tracker_hosts)
    known_tracker_exact = approved_exact | set(fp_domains.EXACT_HOST_CLICK_PATHS.keys())
    out: list[str] = []
    seen: set[str] = set()
    for link in links or ():
        href = str((link or {}).get('href') or '')
        anchor = str((link or {}).get('anchor') or '').strip()
        if not href or not anchor:
            continue
        if not anchor.lower().startswith(('http://', 'https://', 'www.')):
            continue
        href_host = _canonical_host(href)
        if not href_host:
            continue
        anchor_tok = anchor.split()[0]
        ahost = safe_url_hostname(anchor_tok if '//' in anchor_tok else 'http://' + anchor_tok)
        anchor_dom = registrable_domain(ahost) if ahost else ''
        href_dom = registrable_domain(href_host)
        if not anchor_dom or not href_dom:
            continue
        real_hosts = _unwrapped_destinations(href)
        extra_conflicts = [
            h for h in _unwrapped_destinations(href, mixed_case=True)
            if h not in real_hosts and registrable_domain(h) != anchor_dom
        ]
        if not real_hosts and not extra_conflicts and anchor_dom == href_dom:
            continue
        differing = extra_conflicts + [h for h in real_hosts if registrable_domain(h) != anchor_dom]
        if real_hosts and not differing:
            continue
        if not differing:
            is_known_tracker = (
                href_host in known_tracker_exact
                or href_dom in fp_domains.KNOWN_TRACKER_DOMAINS
            )
            if is_known_tracker and sender_reg and anchor_dom == sender_reg:
                continue
        if href_host not in seen:
            seen.add(href_host)
            out.append(href_host)
    return out


def _candidate_priority(
    host: str,
    *,
    mismatch_exact: set[str],
    qr_ocr_att_exact: set[str],
    sender_reg: str,
    familiar_exact: set[str],
    familiar_regs: set[str],
    tracker_exact: set[str],
    tracker_regs: set[str],
    from_extra_only: bool,
) -> int:
    reg = registrable_domain(host)
    # Apply specific risk tags 0-2 first.
    if host in mismatch_exact:
        return PRIORITY_MISMATCH
    if host in SHORTENERS or (reg and reg in SHORTENERS):
        return PRIORITY_SHORTENER
    if host in qr_ocr_att_exact:
        return PRIORITY_QR_OCR_ATT
    # Keep abused shared SaaS platforms at novel priority (never downgraded to familiar).
    if _matches_abused_saas(host):
        return PRIORITY_NOVEL
    # Classify trackers before falling back to rank 3 (novel/SaaS default).
    if host in tracker_exact or (reg and reg in tracker_regs):
        return PRIORITY_TRACKER
    sender_familiar = bool(sender_reg and reg == sender_reg and not is_shared_mailbox_domain(sender_reg))
    if (
        from_extra_only
        or sender_familiar
        or host in familiar_exact
        or (reg and reg in familiar_regs)
    ):
        return PRIORITY_FAMILIAR
    return PRIORITY_NOVEL


def select_candidates(
    msg,
    *,
    own_domain: str = '',
    links=None,
    extra_hosts=(),
    mismatch_hosts=(),
    qr_ocr_att_hosts=(),
    sender_domain: str = '',
    familiar_hosts=(),
    approved_tracker_hosts=(),
    max_candidate_hosts: int = MAX_CANDIDATE_HOSTS,
) -> tuple[list[dict], tuple[str, ...]]:
    """Collect, deduplicate, rank, and bound up to `max_candidate_hosts` unique public hosts.

    Returns ``(selected_candidates, first_three_body_hosts)`` where each candidate dict carries
    ``host``, ``priority``, ``order``, and ``from_extra_only``. Preserves the v23 first-three
    body-link hosts inside the pool and ensures higher-priority QR/OCR/attachment/mismatch hosts
    cannot be crowded out by trailing footer links, while brand-proposal `extra_hosts` never
    displace an existing link host.
    """
    cand_cap = max(0, min(int(max_candidate_hosts), MAX_CANDIDATE_HOSTS))
    if cand_cap == 0:
        return [], ()
    extracted_links = list(extract_links(msg, include_plain=True) if links is None else links)
    sender_reg = registrable_domain(str(sender_domain or '').strip('.').lower()) if sender_domain else ''
    approved_exact, _ = _normalize_hosts(approved_tracker_hosts)
    tracker_exact = approved_exact | set(fp_domains.EXACT_HOST_CLICK_PATHS.keys())
    tracker_regs = set(fp_domains.KNOWN_TRACKER_DOMAINS)
    familiar_exact, familiar_regs = _normalize_hosts(familiar_hosts)
    qr_exact, _ = _normalize_hosts(qr_ocr_att_hosts)
    auto_mismatch = extract_mismatch_hosts(
        extracted_links,
        sender_domain=sender_reg,
        approved_tracker_hosts=approved_exact,
    )
    caller_mismatch, _ = _normalize_hosts(mismatch_hosts)
    mismatch_exact = set(auto_mismatch) | caller_mismatch

    discovered: dict[str, dict] = {}
    first_three_body: list[str] = []
    order_seq = 0

    def _add(raw_val: str, *, source: str) -> None:
        nonlocal order_seq
        host = _canonical_host(raw_val)
        if not host or _is_own_domain(host, own_domain):
            return
        entry = discovered.get(host)
        if entry is None:
            entry = {
                'host': host,
                'order': order_seq,
                'sources': {source},
            }
            discovered[host] = entry
            order_seq += 1
        else:
            entry['sources'].add(source)
        if source == 'body' and host not in first_three_body and len(first_three_body) < MAX_HOSTS:
            first_three_body.append(host)

    for link in extracted_links:
        _add((link or {}).get('href') or '', source='body')
    for value in qr_ocr_att_hosts or ():
        _add(value, source='qr_ocr_att')
    for value in extra_hosts or ():
        _add(value, source='extra')

    all_cands: list[dict] = []
    for entry in discovered.values():
        sources = entry['sources']
        from_extra_only = sources == {'extra'}
        prio = _candidate_priority(
            entry['host'],
            mismatch_exact=mismatch_exact,
            qr_ocr_att_exact=qr_exact,
            sender_reg=sender_reg,
            familiar_exact=familiar_exact,
            familiar_regs=familiar_regs,
            tracker_exact=tracker_exact,
            tracker_regs=tracker_regs,
            from_extra_only=from_extra_only,
        )
        all_cands.append({
            'host': entry['host'],
            'priority': prio,
            'order': entry['order'],
            'from_extra_only': from_extra_only,
        })

    by_host = {c['host']: c for c in all_cands}
    chosen_hosts: list[str] = []
    chosen_set: set[str] = set()

    # 1. Always preserve the v23 first-three body-link hosts in the bounded pool.
    for h in first_three_body:
        if len(chosen_hosts) >= cand_cap:
            break
        if h not in chosen_set:
            chosen_set.add(h)
            chosen_hosts.append(h)

    # 2. Fill remaining pool capacity with highest-priority non-extra hosts (body + QR/OCR/att)
    #    so twelve footer links can never crowd out a QR/OCR/attachment/mismatch/shortener host.
    remaining_links = sorted(
        (c for c in all_cands if not c['from_extra_only'] and c['host'] not in chosen_set),
        key=lambda c: (c['priority'], c['order']),
    )
    for c in remaining_links:
        if len(chosen_hosts) >= cand_cap:
            break
        chosen_set.add(c['host'])
        chosen_hosts.append(c['host'])

    # 3. Brand-proposal extra_hosts enter only if pool room remains (never displace a link host).
    remaining_extra = sorted(
        (c for c in all_cands if c['from_extra_only'] and c['host'] not in chosen_set),
        key=lambda c: (c['priority'], c['order']),
    )
    for c in remaining_extra:
        if len(chosen_hosts) >= cand_cap:
            break
        chosen_set.add(c['host'])
        chosen_hosts.append(c['host'])

    selected = sorted((by_host[h] for h in chosen_hosts), key=lambda c: c['order'])
    return selected, tuple(first_three_body)


def _call_vt_reserve(store, *, now, background=False, delivery_key=None, max_delivery_live=MAX_MAIL_LIVE_HOSTS):
    """Call store.vt_reserve with pacing/delivery-budget kwargs, falling back cleanly for legacy mocks."""
    try:
        return store.vt_reserve(
            now=now,
            background=background,
            delivery_key=delivery_key,
            max_delivery_live=max_delivery_live,
            paced_min_interval_s=PACED_MIN_INTERVAL_S,
            paced_minute_reserve=PACED_MINUTE_RESERVE,
        )
    except TypeError:
        return store.vt_reserve(now=now)


def lookup(
    msg,
    store,
    *,
    own_domain='',
    api_key=None,
    now=None,
    extra_hosts=(),
    links=None,
    mismatch_hosts=(),
    qr_ocr_att_hosts=(),
    sender_domain='',
    familiar_hosts=(),
    approved_tracker_hosts=(),
    max_candidate_hosts=MAX_CANDIDATE_HOSTS,
    max_live_hosts=MAX_LIVE_HOSTS,
    follow_up_enabled=False,
    delivery_key=None,
):
    """Cache-first priority lookup across up to 12 public hosts, with at most 3 live GETs.

    Warm cache hits return immediately at zero quota cost. Cold candidates are ranked by
    Priority 0..5 (never blindly exempting familiar first-party hosts). Any cold candidate
    beyond the immediate live ceiling is returned explicitly as ``status='unknown',
    reason='live_budget'`` (fail-closed, never clean).

    Dry-run callers must opt in explicitly with a disposable store. The main daemon
    never calls this during --dry-run. Exceptions fail open with a bounded log (no URLs).
    """
    raw_key = os.environ.get('VIRUSTOTAL_API_KEY', '') if api_key is None else str(api_key or '')
    key = raw_key.strip()
    if not key:
        return []
    now = time.time() if now is None else float(now)
    live_cap = max(0, min(int(max_live_hosts), MAX_LIVE_HOSTS))
    candidates, first_three_body = select_candidates(
        msg,
        own_domain=own_domain,
        links=links,
        extra_hosts=extra_hosts,
        mismatch_hosts=mismatch_hosts,
        qr_ocr_att_hosts=qr_ocr_att_hosts,
        sender_domain=sender_domain,
        familiar_hosts=familiar_hosts,
        approved_tracker_hosts=approved_tracker_hosts,
        max_candidate_hosts=max_candidate_hosts,
    )
    if not candidates:
        return []

    first_three_set = set(first_three_body)
    results_by_host: dict[str, dict] = {}
    futures = {}
    try:
        while not _LATE_QUOTA.empty():
            stamp = _LATE_QUOTA.get_nowait()
            try:
                store.vt_record_outcome('quota', now=stamp)
            except Exception:
                _LATE_QUOTA.put(stamp)
                raise

        # 1. Cache-first sweep across all bounded candidates (zero quota spend).
        cold_candidates: list[dict] = []
        for cand in candidates:
            host = cand['host']
            cached = store.vt_cached(host, now=now)
            if cached is not None:
                entry = dict(cached, cached=True)
                entry['priority'] = cand['priority']
                results_by_host[host] = entry
            else:
                cold_candidates.append(cand)

        # 2. Order cold candidates for the immediate live slots.
        #    - Brand-proposal extra_hosts never displace an existing link check.
        #    - When follow_up_enabled=True (PR 3 active consumer), dispatch strictly by
        #      Priority 0..5 while guaranteeing displaced cold hosts are queued within the
        #      10-host delivery budget. Otherwise retain v23 immediate coverage for cold
        #      first-three body hosts and allocate remaining slots in Priority 0..5 order.
        if follow_up_enabled:
            ordered_cold = (
                sorted(
                    (c for c in cold_candidates if not c['from_extra_only']),
                    key=lambda c: (c['priority'], c['order']),
                )
                + sorted(
                    (c for c in cold_candidates if c['from_extra_only']),
                    key=lambda c: (c['priority'], c['order']),
                )
            )
        else:
            cold_first_three = sorted(
                (c for c in cold_candidates if not c['from_extra_only'] and c['host'] in first_three_set),
                key=lambda c: c['order'],
            )
            cold_other_links = sorted(
                (c for c in cold_candidates if not c['from_extra_only'] and c['host'] not in first_three_set),
                key=lambda c: (c['priority'], c['order']),
            )
            cold_extra = sorted(
                (c for c in cold_candidates if c['from_extra_only']),
                key=lambda c: (c['priority'], c['order']),
            )
            ordered_cold = cold_first_three + cold_other_links + cold_extra

        selected_live = ordered_cold[:live_cap]
        deferred_cold = ordered_cold[live_cap:]

        # 3. Record over-budget cold candidates explicitly as unknown (never clean).
        for cand in deferred_cold:
            results_by_host[cand['host']] = {
                'host': cand['host'],
                'status': 'unknown',
                'reason': 'live_budget',
                'priority': cand['priority'],
            }

        # 4. Dispatch up to live_cap parallel nonblocking live GETs.
        for cand in selected_live:
            host = cand['host']
            if not _SLOTS.acquire(blocking=False):
                results_by_host[host] = {'host': host, 'status': 'busy', 'priority': cand['priority']}
                store.vt_metric('busy')
                log.warning('virustotal coverage: busy')
                continue
            try:
                status = _call_vt_reserve(
                    store,
                    now=now,
                    background=False,
                    delivery_key=delivery_key,
                    max_delivery_live=MAX_MAIL_LIVE_HOSTS,
                )
            except BaseException:
                _SLOTS.release()
                raise
            if status != 'ok':
                _SLOTS.release()
                results_by_host[host] = {'host': host, 'status': status, 'priority': cand['priority']}
                store.vt_metric(status)
                log.warning('virustotal coverage: %s', status)
                continue
            futures[_submit(host, key)] = cand

        if futures:
            done, _ = wait(futures, timeout=TIMEOUT)
            for future, cand in futures.items():
                host = cand['host']
                result = future.result() if future in done else {'host': host, 'status': 'timeout'}
                result_with_prio = dict(result, priority=cand['priority'])
                results_by_host[host] = result_with_prio
                status = result['status']
                store.vt_cache_put(host, result, now=now,
                                   ttl=HOST_TTL if status == 'ok' else 300 if status == 'unknown' else 60)
                store.vt_metric(status)
                store.vt_record_outcome(status, now=now)
                if status != 'ok':
                    log.warning('virustotal coverage: %s', status)
            for future in futures:
                if future not in done:
                    future.add_done_callback(lambda f, stamp=now: _late_result(f, stamp))
                    future.cancel()
        return [results_by_host[c['host']] for c in candidates if c['host'] in results_by_host]
    except Exception as exc:
        # No exception strings: they may contain transport request headers/PII.
        log.warning('virustotal unavailable: %s', type(exc).__name__)
        try:
            store.vt_metric('unavailable')
        except Exception:
            pass  # a failed ledger cannot persist its own coverage counter
        return [results_by_host[c['host']] for c in candidates if c['host'] in results_by_host]


# --- Durable Async Paced Follow-Up & Late-Hit Escalation (PR 3) -------------

def _first_val(row):
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0] if len(row) else None


@contextmanager
def _pg_tx(db):
    """Open an explicit SQL transaction even when `db.autocommit` is True (e.g. Store.db)."""
    if getattr(db, 'autocommit', False):
        with db.cursor() as cur:
            cur.execute('BEGIN')
        try:
            yield
        except BaseException:
            with suppress(Exception):
                with db.cursor() as cur:
                    cur.execute('ROLLBACK')
            raise
        else:
            with db.cursor() as cur:
                cur.execute('COMMIT')
    elif hasattr(db, '__enter__'):
        with db:
            yield
    else:
        yield


@contextmanager
def _savepoint(db, name: str):
    """Run a best-effort SQL block inside a SAVEPOINT when `db` is in an active transaction."""
    in_tx = False
    if db is not None and hasattr(db, 'get_transaction_status'):
        with suppress(Exception):
            from psycopg2.extensions import TRANSACTION_STATUS_INTRANS
            in_tx = db.get_transaction_status() == TRANSACTION_STATUS_INTRANS
    if not in_tx:
        yield
        return
    with db.cursor() as sp_cur:
        sp_cur.execute(f'SAVEPOINT {name}')
    try:
        yield
    except BaseException:
        with suppress(Exception):
            with db.cursor() as sp_cur:
                sp_cur.execute(f'ROLLBACK TO SAVEPOINT {name}')
                sp_cur.execute(f'RELEASE SAVEPOINT {name}')
        raise
    else:
        with suppress(Exception):
            with db.cursor() as sp_cur:
                sp_cur.execute(f'RELEASE SAVEPOINT {name}')


def deferred_queue_installed(store) -> bool:
    """True when PostgreSQL migration 033 (`vt_deferred_lookup` + `vt_late_escalation`) is present."""
    db = getattr(store, 'db', None)
    if db is None or not getattr(store, 'dsn', None):
        return False
    try:
        with db.cursor() as cur:
            cur.execute(
                "SELECT (to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL "
                "AND to_regclass('dokimasia.vt_late_escalation') IS NOT NULL) AS ok"
            )
            return _first_val(cur.fetchone()) is True
    except Exception:
        with suppress(Exception):
            db.rollback()
        return False


def deferred_candidates_from_lookup(vt_rows) -> list[dict]:
    """Extract ordered deferred cold hosts (`status='unknown', reason='live_budget'`) from Round-1 lookup."""
    out: list[dict] = []
    seen: set[str] = set()
    for idx, item in enumerate(vt_rows or ()):
        if not isinstance(item, dict):
            continue
        if item.get('status') != 'unknown' or item.get('reason') != 'live_budget':
            continue
        host = _canonical_host(item.get('host') or '')
        if not host or host in seen:
            continue
        seen.add(host)
        prio = item.get('priority')
        prio_int = int(prio) if isinstance(prio, int) and not isinstance(prio, bool) else PRIORITY_NOVEL
        out.append({'host': host, 'priority': max(0, min(9, prio_int)), 'order': idx})
    out.sort(key=lambda c: (c['priority'], c['order']))
    return out


def enqueue_deferred_lookups(
    store,
    *,
    mailbox: str,
    uidvalidity: int,
    uid: int,
    message_id: str = '',
    delivery_sha256: str = '',
    candidates=(),
    in_transaction: bool = False,
    ttl_hours: int = DEFERRED_TTL_HOURS,
    max_attempts: int = DEFERRED_MAX_ATTEMPTS,
) -> int:
    """Durably enqueue over-budget cold VT hosts inside or outside an active intake transaction."""
    db = getattr(store, 'db', None)
    mb = (mailbox or '').strip().lower()
    if db is None or not getattr(store, 'dsn', None) or not mb or int(uidvalidity) < 0 or int(uid) < 0:
        return 0
    items = [c for c in (candidates or ()) if isinstance(c, dict) and _canonical_host(c.get('host') or '')]
    if not items:
        return 0
    digest = str(delivery_sha256 or '').strip().lower()
    mid = str(message_id or '').strip()

    def _run(cur) -> int:
        cur.execute("SELECT to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL AS ok")
        if _first_val(cur.fetchone()) is not True:
            return 0
        inserted = 0
        for idx, cand in enumerate(items):
            host = _canonical_host(cand.get('host') or '')
            if not host:
                continue
            prio = int(cand.get('priority', PRIORITY_NOVEL))
            order_val = int(cand.get('order', idx))
            cur.execute(
                """INSERT INTO dokimasia.vt_deferred_lookup
                    (mailbox, uidvalidity, uid, message_id, delivery_sha256,
                     host, priority, cand_order, max_attempts, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now() + (%s || ' hours')::interval)
                ON CONFLICT (mailbox, uidvalidity, uid, host) DO NOTHING""",
                (
                    mb, int(uidvalidity), int(uid), mid, digest,
                    host, max(0, min(9, prio)), max(0, order_val),
                    max(1, int(max_attempts)), str(max(1, int(ttl_hours))),
                ),
            )
            if cur.rowcount == 1:
                inserted += 1
        return inserted

    try:
        if in_transaction:
            with db.cursor() as cur:
                cur.execute('SAVEPOINT sp_vt_deferred_enqueue')
                try:
                    n = _run(cur)
                    cur.execute('RELEASE SAVEPOINT sp_vt_deferred_enqueue')
                    return n
                except Exception:
                    with suppress(Exception):
                        cur.execute('ROLLBACK TO SAVEPOINT sp_vt_deferred_enqueue')
                        cur.execute('RELEASE SAVEPOINT sp_vt_deferred_enqueue')
                    raise
        else:
            with _pg_tx(db), db.cursor() as cur:
                return _run(cur)
    except Exception as exc:
        log.warning('vt_deferred enqueue unavailable (%s)', type(exc).__name__)
        return 0


def has_pending_deferred_vt(cur, mailbox: str, uidvalidity: int, uid: int) -> bool:
    """True when any deferred VT lookup or queued late VT escalation is still pending for this delivery."""
    mb = (mailbox or '').strip().lower()
    if cur is None or not mb or int(uidvalidity) < 0 or int(uid) < 0:
        return False
    in_tx = False
    try:
        conn = getattr(cur, 'connection', None)
        if conn is not None and hasattr(conn, 'get_transaction_status'):
            from psycopg2.extensions import TRANSACTION_STATUS_INTRANS
            in_tx = conn.get_transaction_status() == TRANSACTION_STATUS_INTRANS
    except Exception:
        in_tx = False
    try:
        if in_tx:
            cur.execute('SAVEPOINT sp_vt_pending_check')
        cur.execute("SELECT to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL AS ok")
        if _first_val(cur.fetchone()) is True:
            cur.execute(
                """SELECT 1 FROM dokimasia.vt_deferred_lookup
                   WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                     AND status IN ('queued', 'running')
                     AND expires_at > now()
                   LIMIT 1""",
                (mb, int(uidvalidity), int(uid)),
            )
            if type(_first_val(cur.fetchone())) is int:
                if in_tx:
                    cur.execute('RELEASE SAVEPOINT sp_vt_pending_check')
                return True
        cur.execute("SELECT to_regclass('dokimasia.vt_late_escalation') IS NOT NULL AS ok")
        if _first_val(cur.fetchone()) is True:
            cur.execute(
                """SELECT 1 FROM dokimasia.vt_late_escalation
                   WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                     AND status = 'queued'
                   LIMIT 1""",
                (mb, int(uidvalidity), int(uid)),
            )
            if type(_first_val(cur.fetchone())) is int:
                if in_tx:
                    cur.execute('RELEASE SAVEPOINT sp_vt_pending_check')
                return True
        if in_tx:
            cur.execute('RELEASE SAVEPOINT sp_vt_pending_check')
        return False
    except Exception:
        if in_tx:
            with suppress(Exception):
                cur.execute('ROLLBACK TO SAVEPOINT sp_vt_pending_check')
                cur.execute('RELEASE SAVEPOINT sp_vt_pending_check')
        return False


def recover_expired_deferred_leases(db, mailbox: str, *, now: float | None = None) -> int:
    """Expire stale deferred rows and recover expired running leases cleanly."""
    mb = (mailbox or '').strip().lower()
    if db is None or not mb:
        return 0
    ts = datetime.fromtimestamp(time.time() if now is None else float(now), tz=timezone.utc)
    changed = 0
    with _pg_tx(db), db.cursor() as cur:
        cur.execute("SELECT to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL AS ok")
        if _first_val(cur.fetchone()) is not True:
            return 0
        terminal_deliveries: set[tuple[int, int]] = set()
        # 1. Expire rows past their 24h TTL.
        cur.execute(
            """UPDATE dokimasia.vt_deferred_lookup
                  SET status = 'skipped',
                      error_detail = 'expired',
                      claim_token = NULL,
                      lease_until = NULL,
                      updated_at = %s,
                      finished_at = %s
                WHERE mailbox = %s
                  AND status IN ('queued', 'running')
                  AND expires_at <= %s
                RETURNING uidvalidity, uid""",
            (ts, ts, mb, ts),
        )
        expired_rows = cur.fetchall() or ()
        changed += len(expired_rows)
        for r in expired_rows:
            uv_r = int(r['uidvalidity'] if isinstance(r, dict) else r[0])
            uid_r = int(r['uid'] if isinstance(r, dict) else r[1])
            terminal_deliveries.add((uv_r, uid_r))
        # 2. Fail exhausted expired leases.
        cur.execute(
            """UPDATE dokimasia.vt_deferred_lookup
                  SET status = 'failed',
                      error_detail = 'lease_exhausted',
                      claim_token = NULL,
                      lease_until = NULL,
                      updated_at = %s,
                      finished_at = %s
                WHERE mailbox = %s
                  AND status = 'running'
                  AND lease_until IS NOT NULL
                  AND lease_until <= %s
                  AND attempts >= max_attempts
                RETURNING uidvalidity, uid""",
            (ts, ts, mb, ts),
        )
        exhausted_rows = cur.fetchall() or ()
        changed += len(exhausted_rows)
        for r in exhausted_rows:
            uv_r = int(r['uidvalidity'] if isinstance(r, dict) else r[0])
            uid_r = int(r['uid'] if isinstance(r, dict) else r[1])
            terminal_deliveries.add((uv_r, uid_r))
        # 3. Requeue recoverable expired leases.
        cur.execute(
            """UPDATE dokimasia.vt_deferred_lookup
                  SET status = 'queued',
                      error_detail = 'lease_recovered',
                      claim_token = NULL,
                      lease_until = NULL,
                      next_attempt_at = %s + interval '15 seconds',
                      updated_at = %s
                WHERE mailbox = %s
                  AND status = 'running'
                  AND lease_until IS NOT NULL
                  AND lease_until <= %s
                  AND attempts < max_attempts""",
            (ts, ts, mb, ts),
        )
        changed += cur.rowcount or 0
        for uv_r, uid_r in sorted(terminal_deliveries):
            _clear_pending_if_done(cur, mb, uv_r, uid_r)
    return changed


def claim_next_deferred_lookup(
    db,
    mailbox: str,
    *,
    lease_seconds: int = DEFERRED_LEASE_SECONDS,
    now: float | None = None,
) -> dict | None:
    """Atomically claim the highest-priority runnable deferred VT lookup with a unique claim token."""
    from psycopg2.extras import RealDictCursor
    mb = (mailbox or '').strip().lower()
    if db is None or not mb:
        return None
    now_f = time.time() if now is None else float(now)
    recover_expired_deferred_leases(db, mb, now=now_f)
    ts = datetime.fromtimestamp(now_f, tz=timezone.utc)
    lease_end = ts + timedelta(seconds=max(10, int(lease_seconds)))
    token = secrets.token_hex(16)
    with _pg_tx(db), db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL AS ok")
        if _first_val(cur.fetchone()) is not True:
            return None
        cur.execute(
            """WITH next_row AS (
                   SELECT lookup_id
                     FROM dokimasia.vt_deferred_lookup
                    WHERE mailbox = %s
                      AND status = 'queued'
                      AND next_attempt_at <= %s
                      AND expires_at > %s
                    ORDER BY priority ASC, next_attempt_at ASC, cand_order ASC, lookup_id ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
               )
               UPDATE dokimasia.vt_deferred_lookup q
                  SET status = 'running',
                      attempts = q.attempts + 1,
                      claim_token = %s,
                      lease_until = %s,
                      updated_at = %s
                 FROM next_row
                WHERE q.lookup_id = next_row.lookup_id
               RETURNING q.*""",
            (mb, ts, ts, token, lease_end, ts),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def _evaluate_deferred_malicious(
    store,
    cfg,
    mailbox: str,
    host: str,
    result: dict,
    *,
    from_addr: str = '',
    from_domain: str = '',
    relation: dict | None = None,
) -> tuple[bool, str]:
    """Evaluate a VT host result against THIS mailbox's own trust context (mirrors signals.py)."""
    from . import baseline as _baseline
    from . import brand_candidates as _brand_candidates
    from . import signals as _signals

    if result.get('status') != 'ok':
        return False, str(result.get('status') or 'unknown')
    malicious = int(result.get('malicious') or 0)
    total = int(result.get('total') or 0)
    if not _signals.credible_vt_count(malicious, total):
        return False, 'below_threshold'

    db = getattr(store, 'db', None)
    # Brand ownership + trusted sister domains (mailbox-scoped; SAVEPOINT-guarded inside active tx).
    # Preserve BrandRegistry so custom v2 shared_service_domains / shortener_domains NEVER grant
    # same_vt_brand suppression on credible VT detections.
    brand_reg = None
    try:
        with _savepoint(db, 'sp_vt_brand_sets'):
            base_brands = getattr(getattr(cfg, 'brands', None), 'registry', None)
            if base_brands is None:
                base_brands = getattr(getattr(cfg, 'brands', None), 'domains', ()) if cfg is not None else ()
            brand_reg = _brand_candidates.approved_registry(store, base_brands)
    except Exception:
        brand_reg = None
    if from_domain and _signals.same_vt_brand(from_domain, host, brand_reg):
        return False, 'same_brand'

    try:
        if from_domain and hasattr(store, 'trusted_sister_domains'):
            from . import features as _features
            from .brand_domains import BUILTIN_REGISTRY as _BUILTIN_BRANDS
            from_reg = _features.registrable_domain(from_domain)
            host_reg = _features.registrable_domain(host)
            shared_or_short = (
                not from_reg
                or not host_reg
                or _features.is_multi_tenant_host(from_domain)
                or _features.is_multi_tenant_host(host)
                or _features.is_shared_mailbox_domain(from_domain, brand_registry=brand_reg)
                or _features.is_shared_mailbox_domain(host, brand_registry=brand_reg)
                or _BUILTIN_BRANDS.is_shared_service_domain(from_domain)
                or _BUILTIN_BRANDS.is_shared_service_domain(host)
                or _BUILTIN_BRANDS.is_shortener_domain(from_domain)
                or _BUILTIN_BRANDS.is_shortener_domain(host)
            )
            if not shared_or_short:
                with _savepoint(db, 'sp_vt_sister_domains'):
                    for pair in store.trusted_sister_domains() or ():
                        if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] and pair[1]:
                            p0 = _features.registrable_domain(str(pair[0]).strip().lower())
                            p1 = _features.registrable_domain(str(pair[1]).strip().lower())
                            if {from_reg, host_reg} == {p0, p1}:
                                return False, 'same_brand'
    except Exception:
        pass

    # Human-trusted correspondent check (scoped to this mailbox)
    rel = relation if isinstance(relation, dict) else {}
    if _baseline.human_trusted(rel.get('kind'), rel.get('kind_source')):
        return False, 'human_trusted'
    if from_addr and cfg is not None:
        trusted_cfg = {str(a).strip().lower() for a in (getattr(cfg, 'trusted_senders', ()) or ()) if a}
        if from_addr.strip().lower() in trusted_cfg:
            return False, 'human_trusted'
    # Live contact table check for human trust in case relation changed after intake
    if db is not None and from_addr:
        try:
            with _savepoint(db, 'sp_vt_human_trust'), db.cursor() as ccur:
                ccur.execute("SELECT to_regclass('dokimasia.contact') IS NOT NULL AS ok")
                if _first_val(ccur.fetchone()) is True:
                    ccur.execute(
                        """SELECT kind, kind_source FROM dokimasia.contact
                           WHERE mailbox = %s AND addr = %s LIMIT 1""",
                        (mailbox.strip().lower(), from_addr.strip().lower()),
                    )
                    crow = ccur.fetchone()
                    if crow is not None:
                        ckind = crow['kind'] if isinstance(crow, dict) else crow[0]
                        csrc = crow['kind_source'] if isinstance(crow, dict) else crow[1]
                        if _baseline.human_trusted(ckind, csrc):
                            return False, 'human_trusted'
        except Exception:
            pass

    return True, 'credible_malicious'


def _load_json_dict(raw) -> dict:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip().startswith('{'):
        with suppress(ValueError):
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
    return {}


def _clear_pending_if_done(cur, mailbox: str, uidvalidity: int, uid: int) -> bool:
    """Clear vt_deferred_pending on mail.decision_evidence when 0 deferred rows remain pending."""
    cur.execute(
        """SELECT count(*) FROM dokimasia.vt_deferred_lookup
           WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
             AND status IN ('queued', 'running')""",
        (mailbox, int(uidvalidity), int(uid)),
    )
    rem = int(_first_val(cur.fetchone()) or 0)
    if rem > 0:
        return False
    cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL AS ok")
    if _first_val(cur.fetchone()) is True:
        cur.execute(
            """SELECT decision_evidence FROM dokimasia.mail
               WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
               FOR UPDATE""",
            (mailbox, int(uidvalidity), int(uid)),
        )
        mrow = cur.fetchone()
        if mrow is not None:
            ev = _load_json_dict(_first_val(mrow))
            if ev.get('vt_deferred_pending'):
                ev['vt_deferred_pending'] = False
                cur.execute(
                    """UPDATE dokimasia.mail
                          SET decision_evidence = %s
                        WHERE mailbox = %s AND uidvalidity = %s AND uid = %s""",
                    (json.dumps(ev, ensure_ascii=False, default=str), mailbox, int(uidvalidity), int(uid)),
                )
    return True


def process_one_deferred_lookup(
    store,
    cfg,
    row: dict,
    *,
    api_key: str | None = None,
    now: float | None = None,
    fetch_fn=None,
) -> dict:
    """Process one claimed deferred VT lookup with atomic pacing, claim-token fencing, and late-hit escalation."""
    db = getattr(store, 'db', None)
    if db is None:
        return {'status': 'error', 'reason': 'no_db'}

    lookup_id = int(row['lookup_id'])
    mailbox = str(row['mailbox']).strip().lower()
    uidvalidity = int(row['uidvalidity'])
    uid = int(row['uid'])
    host = _canonical_host(row.get('host') or '')
    claim_token = str(row.get('claim_token') or '')
    attempts = int(row.get('attempts') or 1)
    max_attempts = int(row.get('max_attempts') or DEFERRED_MAX_ATTEMPTS)
    message_id = str(row.get('message_id') or '').strip()
    delivery_sha256 = str(row.get('delivery_sha256') or '').strip().lower()
    now_f = time.time() if now is None else float(now)
    ts = datetime.fromtimestamp(now_f, tz=timezone.utc)

    raw_key = os.environ.get('VIRUSTOTAL_API_KEY', '') if api_key is None else str(api_key or '')
    key = raw_key.strip()
    if not host:
        with _pg_tx(db), db.cursor() as cur:
            cur.execute(
                """UPDATE dokimasia.vt_deferred_lookup
                      SET status = 'skipped', error_detail = 'invalid_host',
                          claim_token = NULL, lease_until = NULL,
                          updated_at = %s, finished_at = %s
                    WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                (ts, ts, lookup_id, claim_token),
            )
            _clear_pending_if_done(cur, mailbox, uidvalidity, uid)
        return {'lookup_id': lookup_id, 'status': 'skipped', 'reason': 'invalid_host'}

    # 1. Check mailbox-scoped cache FIRST (zero quota spend; still evaluated against this delivery's trust context).
    cached = store.vt_cached(host, now=now_f)
    if cached is not None:
        result = dict(cached, host=host, cached=True)
    else:
        if not key:
            with _pg_tx(db), db.cursor() as cur:
                cur.execute(
                    """UPDATE dokimasia.vt_deferred_lookup
                          SET status = 'skipped', error_detail = 'no_api_key',
                              claim_token = NULL, lease_until = NULL,
                              updated_at = %s, finished_at = %s
                        WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                    (ts, ts, lookup_id, claim_token),
                )
                _clear_pending_if_done(cur, mailbox, uidvalidity, uid)
            return {'lookup_id': lookup_id, 'status': 'skipped', 'reason': 'no_api_key'}

        # 2. Verify claim_token is still owned before spending VT quota, then reserve atomically.
        with _pg_tx(db), db.cursor() as cur:
            cur.execute(
                """SELECT 1 FROM dokimasia.vt_deferred_lookup
                    WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                (lookup_id, claim_token),
            )
            if cur.fetchone() is None:
                return {'lookup_id': lookup_id, 'status': 'lease_lost'}

        reserve_status = _call_vt_reserve(
            store,
            now=now_f,
            background=True,
            delivery_key=(mailbox, uidvalidity, uid),
            max_delivery_live=MAX_MAIL_LIVE_HOSTS,
        )
        if reserve_status in ('paced', 'reserved', 'disabled', 'quota'):
            if reserve_status == 'paced':
                delay_s = PACED_MIN_INTERVAL_S
            elif reserve_status == 'reserved':
                delay_s = 15.0
            else:
                dis_until = store.vt_quota_disabled_until() if hasattr(store, 'vt_quota_disabled_until') else 0.0
                delay_s = max(15.0, min(3600.0, (dis_until - now_f) if dis_until > now_f else 60.0))
            next_at = ts + timedelta(seconds=delay_s)
            with _pg_tx(db), db.cursor() as cur:
                cur.execute(
                    """UPDATE dokimasia.vt_deferred_lookup
                          SET status = 'queued',
                              attempts = GREATEST(0, attempts - 1),
                              claim_token = NULL,
                              lease_until = NULL,
                              next_attempt_at = %s,
                              error_detail = %s,
                              updated_at = %s
                        WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                    (next_at, reserve_status, ts, lookup_id, claim_token),
                )
            return {'lookup_id': lookup_id, 'status': 'deferred', 'reason': reserve_status}

        if reserve_status == 'delivery_cap':
            with _pg_tx(db), db.cursor() as cur:
                cur.execute(
                    """UPDATE dokimasia.vt_deferred_lookup
                          SET status = 'skipped',
                              error_detail = 'delivery_cap',
                              claim_token = NULL,
                              lease_until = NULL,
                              updated_at = %s,
                              finished_at = %s
                        WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                    (ts, ts, lookup_id, claim_token),
                )
                _clear_pending_if_done(cur, mailbox, uidvalidity, uid)
            return {'lookup_id': lookup_id, 'status': 'skipped', 'reason': 'delivery_cap'}

        if reserve_status != 'ok':
            with _pg_tx(db), db.cursor() as cur:
                cur.execute(
                    """UPDATE dokimasia.vt_deferred_lookup
                          SET status = 'queued',
                              attempts = GREATEST(0, attempts - 1),
                              claim_token = NULL,
                              lease_until = NULL,
                              next_attempt_at = %s + interval '30 seconds',
                              error_detail = %s,
                              updated_at = %s
                        WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                    (ts, str(reserve_status), ts, lookup_id, claim_token),
                )
            return {'lookup_id': lookup_id, 'status': 'deferred', 'reason': str(reserve_status)}

        # 3. Live domain-only GET outside any DB lock.
        runner = fetch_fn or fetch
        try:
            fetched = runner(host, key)
            result = dict(fetched, host=host, cached=False) if isinstance(fetched, dict) else {'host': host, 'status': 'api_error', 'cached': False}
        except Exception:
            result = {'host': host, 'status': 'api_error', 'cached': False}

        vt_st = str(result.get('status') or 'api_error')
        with suppress(Exception):
            store.vt_cache_put(
                host,
                {k: v for k, v in result.items() if k != 'cached'},
                now=now_f,
                ttl=HOST_TTL if vt_st == 'ok' else 300 if vt_st == 'unknown' else 60,
            )
            store.vt_metric(vt_st)
            store.vt_record_outcome(vt_st, now=now_f)

        if vt_st in ('timeout', 'api_error', 'quota', 'busy'):
            if attempts < max_attempts:
                backoff_s = DEFERRED_BACKOFF_BASE_S * (2 ** max(0, attempts - 1))
                if vt_st == 'quota' and hasattr(store, 'vt_quota_disabled_until'):
                    dis_until = store.vt_quota_disabled_until()
                    if dis_until > now_f:
                        backoff_s = max(backoff_s, min(3600.0, dis_until - now_f))
                next_at = ts + timedelta(seconds=backoff_s)
                with _pg_tx(db), db.cursor() as cur:
                    cur.execute(
                        """UPDATE dokimasia.vt_deferred_lookup
                              SET status = 'queued',
                                  claim_token = NULL,
                                  lease_until = NULL,
                                  next_attempt_at = %s,
                                  result_status = %s,
                                  error_detail = %s,
                                  updated_at = %s
                            WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                        (next_at, vt_st, vt_st, ts, lookup_id, claim_token),
                    )
                    if cur.rowcount == 0:
                        return {'lookup_id': lookup_id, 'status': 'lease_lost'}
                return {'lookup_id': lookup_id, 'status': 'retry', 'vt_status': vt_st}
            with _pg_tx(db), db.cursor() as cur:
                cur.execute(
                    """UPDATE dokimasia.vt_deferred_lookup
                          SET status = 'failed',
                              claim_token = NULL,
                              lease_until = NULL,
                              result_status = %s,
                              error_detail = %s,
                              updated_at = %s,
                              finished_at = %s
                        WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
                    (vt_st, vt_st, ts, ts, lookup_id, claim_token),
                )
                if cur.rowcount == 0:
                    return {'lookup_id': lookup_id, 'status': 'lease_lost'}
                _clear_pending_if_done(cur, mailbox, uidvalidity, uid)
            return {'lookup_id': lookup_id, 'status': 'failed', 'vt_status': vt_st}

    # 4. Atomic claim-fenced completion + delivery evaluation + durable late-hit escalation.
    vt_st = str(result.get('status') or 'unknown')
    malicious = max(0, int(result.get('malicious') or 0))
    suspicious = max(0, int(result.get('suspicious') or 0))
    total = max(0, int(result.get('total') or 0))
    escalated = False
    eval_reason = vt_st

    with _pg_tx(db), db.cursor() as cur:
        cur.execute(
            """SELECT lookup_id FROM dokimasia.vt_deferred_lookup
                WHERE lookup_id = %s AND status = 'running' AND claim_token = %s
                FOR UPDATE""",
            (lookup_id, claim_token),
        )
        if cur.fetchone() is None:
            return {'lookup_id': lookup_id, 'status': 'lease_lost'}

        from_addr = ''
        from_domain = ''
        eff_mid = message_id
        ev: dict = {}
        has_mail_row = False
        cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL AS ok")
        if _first_val(cur.fetchone()) is True:
            cur.execute(
                """SELECT from_addr, from_domain, message_id, decision_evidence
                     FROM dokimasia.mail
                    WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                    FOR UPDATE""",
                (mailbox, uidvalidity, uid),
            )
            mrow = cur.fetchone()
            if mrow is not None:
                has_mail_row = True
                if isinstance(mrow, dict):
                    from_addr = str(mrow.get('from_addr') or '').strip().lower()
                    from_domain = str(mrow.get('from_domain') or '').strip().lower()
                    eff_mid = eff_mid or str(mrow.get('message_id') or '').strip()
                    ev = _load_json_dict(mrow.get('decision_evidence'))
                else:
                    from_addr = str(mrow[0] or '').strip().lower()
                    from_domain = str(mrow[1] or '').strip().lower()
                    eff_mid = eff_mid or str(mrow[2] or '').strip()
                    ev = _load_json_dict(mrow[3])

        facts_ev = ev.get('facts') if isinstance(ev.get('facts'), dict) else {}
        if not from_addr:
            from_addr = str(facts_ev.get('from_addr') or '').strip().lower()
        if not from_domain:
            from_domain = str(facts_ev.get('from_domain') or facts_ev.get('registrable_domain') or '').strip().lower()
        relation_ev = ev.get('relation') if isinstance(ev.get('relation'), dict) else None

        is_malicious, eval_reason = _evaluate_deferred_malicious(
            store,
            cfg,
            mailbox,
            host,
            result,
            from_addr=from_addr,
            from_domain=from_domain,
            relation=relation_ev,
        )

        cur.execute(
            """UPDATE dokimasia.vt_deferred_lookup
                  SET status = 'done',
                      claim_token = NULL,
                      lease_until = NULL,
                      result_status = %s,
                      malicious = %s,
                      suspicious = %s,
                      total = %s,
                      error_detail = %s,
                      updated_at = %s,
                      finished_at = %s
                WHERE lookup_id = %s AND status = 'running' AND claim_token = %s""",
            (vt_st, malicious, suspicious, total, eval_reason, ts, ts, lookup_id, claim_token),
        )

        cur.execute(
            """SELECT count(*) FROM dokimasia.vt_deferred_lookup
               WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                 AND status IN ('queued', 'running')""",
            (mailbox, uidvalidity, uid),
        )
        remaining_pending = int(_first_val(cur.fetchone()) or 0)

        vt_res_map = dict(ev.get('vt_deferred_results')) if isinstance(ev.get('vt_deferred_results'), dict) else {}
        vt_res_map[host] = {
            'host': host,
            'status': vt_st,
            'malicious': malicious,
            'suspicious': suspicious,
            'total': total,
            'cached': bool(result.get('cached')),
            'eval': eval_reason,
        }
        ev['vt_deferred_results'] = vt_res_map
        ev['vt_deferred_pending'] = remaining_pending > 0

        if is_malicious:
            escalated = True
            new_rev = int(ev.get('evidence_revision') or 0) + 1
            cur_level = int(ev.get('effective_level') or 0)
            target_level = max(cur_level, 2)
            target_action = 'flag_only'
            target_colour = 'red' if target_level >= 3 else 'orange'
            ev['evidence_revision'] = new_rev
            ev['hard'] = True
            ev['vt_late_malicious'] = True
            ev['deferred_learning_vetoed'] = True
            ev['effective_level'] = target_level
            hit_text = f"virustotal (deferred): {host} {malicious}/{total} malicious"
            hard_hits = list(ev.get('hard_hits') or ())
            if hit_text not in hard_hits:
                hard_hits.append(hit_text)
            ev['hard_hits'] = hard_hits
            sig_codes = list(ev.get('signal_codes') or ())
            if 'virustotal_malicious' not in sig_codes:
                sig_codes.append('virustotal_malicious')
            ev['signal_codes'] = sig_codes
            ev['floor'] = 'suspicious' if ev.get('floor') in (None, '', 'safe', 'review') else ev['floor']

            # Revoke any archive credit granted before the late VT hit arrived.
            if eff_mid:
                with suppress(Exception):
                    with _savepoint(db, 'sp_vt_rev_credit'):
                        from . import profile_behavior as _pb
                        _pb.reverse_adverse_archive_credit(cur, mailbox, eff_mid, reason='vt_deferred_malicious')

            # Optionally trigger a high-priority Stage-2 investigation if enabled and no job exists yet.
            stage2_requested = False
            cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
            if _first_val(cur.fetchone()) is True:
                cur.execute(
                    """SELECT 1 FROM dokimasia.investigator_job
                       WHERE mailbox = %s AND uidvalidity = %s AND uid = %s LIMIT 1""",
                    (mailbox, uidvalidity, uid),
                )
                if cur.fetchone() is None and os.environ.get('DOKIMASIA_INVESTIGATOR', '1') != '0':
                    cur.execute(
                        """INSERT INTO dokimasia.investigator_job
                            (mailbox, uidvalidity, uid, message_id, gate_reasons,
                             phase1_level, phase1_verdict, phase1_confidence, hold_alert, payload)
                        VALUES (%s, %s, %s, %s, %s, %s, 'suspicious', 0.9, false, %s)
                        ON CONFLICT (mailbox, uidvalidity, uid) DO NOTHING""",
                        (
                            mailbox, uidvalidity, uid, eff_mid,
                            ['virustotal_deferred_malicious'],
                            target_level,
                            json.dumps({
                                'delivery_sha256': delivery_sha256,
                                'raw_sha256': delivery_sha256,
                                'facts': facts_ev or {'from_addr': from_addr, 'from_domain': from_domain},
                                'signals': {'hard': True, 'hard_hits': hard_hits, 'signal_codes': sig_codes},
                                'decision': {'level': target_level, 'action': target_action, 'reasons': [hit_text]},
                                'evidence_revision': new_rev,
                            }, ensure_ascii=False, default=str),
                        ),
                    )
                    stage2_requested = cur.rowcount == 1

            effect_key = f"vt_late:{uidvalidity}:{uid}:{host}"
            cur.execute(
                """INSERT INTO dokimasia.vt_late_escalation
                    (mailbox, uidvalidity, uid, message_id, delivery_sha256,
                     host, malicious, suspicious, total, revision, effect_key,
                     target_level, target_action, target_colour, stage2_recheck_requested)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (mailbox, effect_key) DO NOTHING""",
                (
                    mailbox, uidvalidity, uid, eff_mid, delivery_sha256,
                    host, malicious, suspicious, total, new_rev, effect_key,
                    target_level, target_action, target_colour, stage2_requested,
                ),
            )

        if has_mail_row:
            cur.execute(
                """UPDATE dokimasia.mail
                      SET decision_evidence = %s
                    WHERE mailbox = %s AND uidvalidity = %s AND uid = %s""",
                (json.dumps(ev, ensure_ascii=False, default=str), mailbox, uidvalidity, uid),
            )

    return {
        'lookup_id': lookup_id,
        'status': 'done',
        'vt_status': vt_st,
        'escalated': escalated,
        'reason': eval_reason,
    }


def has_pending_work(store, mailbox: str) -> bool:
    """True when this mailbox has pending deferred VT lookups or queued late escalations."""
    db = getattr(store, 'db', None)
    mb = (mailbox or '').strip().lower()
    if db is None or not mb:
        return False
    try:
        with _pg_tx(db), db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.vt_late_escalation') IS NOT NULL AS ok")
            if _first_val(cur.fetchone()) is True:
                cur.execute(
                    """SELECT 1 FROM dokimasia.vt_late_escalation
                        WHERE mailbox = %s AND status = 'queued' LIMIT 1""",
                    (mb,),
                )
                if cur.fetchone() is not None:
                    return True
            cur.execute("SELECT to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL AS ok")
            if _first_val(cur.fetchone()) is True:
                cur.execute(
                    """SELECT 1 FROM dokimasia.vt_deferred_lookup
                        WHERE mailbox = %s AND status IN ('queued', 'running')
                          AND expires_at > now() LIMIT 1""",
                    (mb,),
                )
                if cur.fetchone() is not None:
                    return True
    except Exception:
        return False
    return False


def _release_clean_deferred_vt_deliveries(
    store,
    mailbox: str,
    *,
    cfg=None,
    box=None,
    limit: int = 20,
) -> int:
    """Commit deferred positive learning and stamp deferred Checked for clean deferred VT completions."""
    db = getattr(store, 'db', None)
    if db is None or not mailbox:
        return 0
    released = 0
    try:
        from . import investigator_worker as _iw
        candidates: list[tuple[int, int, str, str, dict]] = []
        with _pg_tx(db), db.cursor() as cur:
            cur.execute(
                """SELECT (to_regclass('dokimasia.mail') IS NOT NULL
                           AND to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL) AS ok"""
            )
            if _first_val(cur.fetchone()) is not True:
                return 0
            cur.execute(
                """SELECT DISTINCT q.uidvalidity, q.uid, m.message_id, m.from_addr, m.decision_evidence
                     FROM dokimasia.vt_deferred_lookup q
                     JOIN dokimasia.mail m
                       ON m.mailbox = q.mailbox AND m.uidvalidity = q.uidvalidity AND m.uid = q.uid
                    WHERE q.mailbox = %s
                      AND q.status IN ('done', 'skipped', 'failed')
                      AND q.finished_at >= now() - interval '24 hours'
                      AND m.decision_evidence IS NOT NULL
                      AND left(ltrim(m.decision_evidence::text), 1) = '{'
                      AND COALESCE((m.decision_evidence::jsonb->>'hard')::boolean, false) = false
                      AND (
                          (
                              (m.decision_evidence::jsonb ? 'deferred_learning')
                              AND COALESCE((m.decision_evidence::jsonb->>'deferred_learning_committed')::boolean, false) = false
                              AND COALESCE((m.decision_evidence::jsonb->>'deferred_learning_vetoed')::boolean, false) = false
                          )
                          OR (
                              (m.decision_evidence::jsonb ? 'thread_turn_snapshot')
                              AND COALESCE((m.decision_evidence::jsonb->>'deferred_thread_turn_committed')::boolean, false) = false
                              AND COALESCE((m.decision_evidence::jsonb->>'deferred_learning_vetoed')::boolean, false) = false
                          )
                          OR COALESCE((m.decision_evidence::jsonb->>'vt_checked_pending')::boolean, false) = true
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM dokimasia.vt_deferred_lookup p
                           WHERE p.mailbox = q.mailbox AND p.uidvalidity = q.uidvalidity AND p.uid = q.uid
                             AND p.status IN ('queued', 'running') AND p.expires_at > now()
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM dokimasia.vt_late_escalation e
                           WHERE e.mailbox = q.mailbox AND e.uidvalidity = q.uidvalidity AND e.uid = q.uid
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM dokimasia.investigator_job j
                           WHERE j.mailbox = q.mailbox AND j.uidvalidity = q.uidvalidity AND j.uid = q.uid
                             AND j.status IN ('queued', 'running')
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM dokimasia.investigator_outbox o
                           WHERE o.mailbox = q.mailbox AND o.uidvalidity = q.uidvalidity AND o.uid = q.uid
                             AND o.status = 'queued'
                      )
                    ORDER BY q.uidvalidity ASC, q.uid ASC
                    LIMIT %s""",
                (mailbox, int(limit)),
            )
            for r in cur.fetchall() or ():
                if isinstance(r, dict):
                    uv_val = int(r['uidvalidity'])
                    uid_val = int(r['uid'])
                    mid_val = str(r.get('message_id') or '').strip()
                    from_val = str(r.get('from_addr') or '').strip().lower()
                    ev_val = _load_json_dict(r.get('decision_evidence'))
                else:
                    uv_val = int(r[0])
                    uid_val = int(r[1])
                    mid_val = str(r[2] or '').strip()
                    from_val = str(r[3] or '').strip().lower()
                    ev_val = _load_json_dict(r[4])
                candidates.append((uv_val, uid_val, mid_val, from_val, ev_val))
        for uv_val, uid_val, mid_val, from_val, ev_val in candidates:
            if _iw._commit_deferred_thread_turn(store, mailbox, uv_val, uid_val):
                released += 1
            if _iw._commit_deferred_learning(store, mailbox, uv_val, uid_val):
                released += 1
            if (
                ev_val.get('vt_checked_pending')
                and not ev_val.get('hard')
                and not ev_val.get('vt_late_malicious')
                and not ev_val.get('deferred_learning_vetoed')
                and box is not None
                and cfg is not None
            ):
                detail = _iw._checked_action(
                    box, cfg, db, mailbox,
                    uidvalidity=uv_val,
                    uid=uid_val,
                    expected_mid=mid_val,
                    from_addr=from_val,
                )
                if detail != 'checked_vt_pending':
                    with _pg_tx(db), db.cursor() as cur:
                        cur.execute(
                            """SELECT decision_evidence FROM dokimasia.mail
                                WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                                FOR UPDATE""",
                            (mailbox, uv_val, uid_val),
                        )
                        mrow = cur.fetchone()
                        if mrow is not None:
                            cur_ev = _load_json_dict(
                                mrow.get('decision_evidence') if isinstance(mrow, dict) else mrow[0]
                            )
                            cur_ev['vt_checked_pending'] = False
                            cur_ev['vt_checked_result'] = detail
                            if detail == 'checked':
                                res_d = dict(cur_ev.get('result')) if isinstance(cur_ev.get('result'), dict) else {}
                                res_d['checked'] = True
                                cur_ev['result'] = res_d
                            cur.execute(
                                """UPDATE dokimasia.mail
                                      SET decision_evidence = %s
                                    WHERE mailbox = %s AND uidvalidity = %s AND uid = %s""",
                                (json.dumps(cur_ev, ensure_ascii=False, default=str), mailbox, uv_val, uid_val),
                            )
                    if detail == 'checked':
                        released += 1
    except Exception as exc:
        log.warning('vt_deferred clean release skipped (%s)', type(exc).__name__)
    return released


def drain_late_escalations(store, cfg, box, *, limit: int = 10) -> list[dict]:
    """Drain queued late VT escalations for this mailbox ONLY (single writer, independent of Stage 2)."""
    from psycopg2.extras import RealDictCursor
    from . import actions as _actions
    from . import investigator_worker as _iw
    from . import profile_actions as _pa
    from . import profile_behavior as _pb

    db = getattr(store, 'db', None)
    mailbox = str(getattr(getattr(cfg, 'imap', None), 'mailbox', '') or '').strip().lower()
    if db is None or not getattr(store, 'dsn', None) or not mailbox:
        return []

    lock_key = f'vt-late-escalation:{mailbox}'
    lock_held = False
    rows: list[dict] = []
    results: list[dict] = []
    opts = _actions.label_opts(cfg)
    mode = str(getattr(getattr(cfg, 'actions', None), 'mode', 'dark') or 'dark').strip().lower()
    try:
        try:
            with _pg_tx(db), db.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT to_regclass('dokimasia.vt_late_escalation') IS NOT NULL AS ok")
                if _first_val(cur.fetchone()) is not True:
                    return []
                cur.execute('SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS ok', (lock_key,))
                if _first_val(cur.fetchone()) is not True:
                    return []
                lock_held = True
                cur.execute(
                    """SELECT * FROM dokimasia.vt_late_escalation
                        WHERE mailbox = %s AND status = 'queued'
                        ORDER BY escalation_id ASC
                        LIMIT %s""",
                    (mailbox, int(limit)),
                )
                rows = [dict(r) for r in cur.fetchall()]
        except Exception as exc:
            log.warning('vt_late_escalation read unavailable (%s)', type(exc).__name__)
            return []

        for row in rows:
            esc_id = int(row['escalation_id'])
            uv = int(row['uidvalidity'])
            uid = int(row['uid'])
            expected_mid = str(row.get('message_id') or '').strip()
            snap_digest = str(row.get('delivery_sha256') or '').strip().lower()
            has_valid_snap = len(snap_digest) == 64 and all(ch in '0123456789abcdef' for ch in snap_digest)
            host = str(row.get('host') or '')
            mal = int(row.get('malicious') or 0)
            tot = int(row.get('total') or 0)
            target_level = max(2, int(row.get('target_level') or 2))
            target_action = str(row.get('target_action') or 'flag_only')
            target_colour = str(row.get('target_colour') or ('red' if target_level >= 3 else 'orange'))

            from_addr = ''
            sender_name = ''
            with _pg_tx(db), db.cursor() as cur:
                cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL AS ok")
                if _first_val(cur.fetchone()) is True:
                    cur.execute(
                        """SELECT from_addr, decision_evidence FROM dokimasia.mail
                           WHERE mailbox = %s AND uidvalidity = %s AND uid = %s LIMIT 1""",
                        (mailbox, uv, uid),
                    )
                    mrow = cur.fetchone()
                    if mrow is not None:
                        from_addr = str((mrow['from_addr'] if isinstance(mrow, dict) else mrow[0]) or '').strip().lower()
                        ev = _load_json_dict(mrow['decision_evidence'] if isinstance(mrow, dict) else mrow[1])
                        sender_name = str((ev.get('facts') or {}).get('display_name') or '')

            imap_detail = 'no_imap_change'
            final_status = 'applied'
            stage2_action_id = None
            alert_text = (
                f"Late VirusTotal malicious detection: {host} ({mal}/{tot} engines) "
                f"— sender {from_addr or 'unknown'}."
            )

            should_mutate = mode not in ('dark', 'card_only') and box is not None
            defer_to_profile_outbox = bool(
                should_mutate
                and hasattr(box, 'profile_probe')
                and has_valid_snap
            )
            if mode == 'dark':
                imap_detail = 'dark_mode'
            elif mode == 'card_only':
                imap_detail = 'card_only'
            elif defer_to_profile_outbox:
                imap_detail = 'outbox_queued'
            elif should_mutate:
                try:
                    cur_uv = box.select('INBOX', readonly=False)
                    if cur_uv and uv and int(cur_uv) != uv:
                        imap_detail = 'uidvalidity_mismatch'
                    else:
                        state = _iw._peek_inbox_state(box, uid)
                        if state is None:
                            imap_detail = 'message_not_in_inbox'
                        elif expected_mid and (
                            not state.get('message_id')
                            or state['message_id'].strip().lower() != expected_mid.lower()
                        ):
                            imap_detail = 'message_id_mismatch'
                        else:
                            raw_flags = list(state.get('flags') or ())
                            flags_low = {str(f).strip().lower() for f in raw_flags}
                            supports_kw = getattr(box, 'supports_custom_keywords', True) is not False
                            ledger_owned = False
                            if '\\flagged' in flags_low and not supports_kw:
                                from . import card_intents as _ci
                                ledger_owned = _ci._ledger_proves_dokimasia_flagged(
                                    db, mailbox, expected_mid, uid=uid, uidvalidity=uv,
                                )
                            owned_flag = (
                                '\\flagged' in flags_low
                                and _actions.can_modify_existing_flag(
                                    raw_flags,
                                    supports_custom_keywords=supports_kw,
                                    ledger_owned=ledger_owned,
                                )
                            )
                            if '\\flagged' in flags_low and not owned_flag:
                                imap_detail = 'preserved_existing_flag'
                            else:
                                flag_res = _iw._apply_flag_condstore(
                                    box, uid, target_colour, esc_id, state.get('modseq'),
                                    level=target_level, opts=opts,
                                    current_flags=raw_flags,
                                    allow_dokimasia_upgrade=owned_flag,
                                    ledger_owned=ledger_owned,
                                )
                                if flag_res in ('accepted', 'labelled'):
                                    imap_detail = f"{'flagged' if flag_res == 'accepted' else 'labelled'}:{target_colour}"
                                elif flag_res == 'modified':
                                    imap_detail = 'condstore_modified'
                                else:
                                    imap_detail = 'flag_rejected'
                                    final_status = 'uncertain'
                except Exception as exc:
                    imap_detail = f'imap_error:{type(exc).__name__}'
                    final_status = 'uncertain'

            emit_alert = mode != 'dark'
            with _pg_tx(db), db.cursor() as cur:
                if (emit_alert or defer_to_profile_outbox) and from_addr:
                    with suppress(Exception):
                        with _savepoint(db, 'sp_vt_sender_lock'):
                            from .decisions import _same_sender_lock
                            _same_sender_lock(cur, mailbox, from_addr)
                if expected_mid:
                    with suppress(Exception):
                        with _savepoint(db, 'sp_vt_rev_credit_drain'):
                            _pb.reverse_adverse_archive_credit(cur, mailbox, expected_mid, reason='vt_deferred_malicious')
                bound = False
                if (emit_alert or defer_to_profile_outbox) and has_valid_snap:
                    cur.execute('SAVEPOINT sp_vt_late_card')
                    try:
                        with db.cursor(cursor_factory=RealDictCursor) as pcur:
                            res_pa = _pa.enqueue_stage2_action(
                                pcur,
                                mailbox=mailbox,
                                uv=uv,
                                uid=uid,
                                snapshot=snap_digest,
                                dossier={
                                    'version': 1,
                                    'level': target_level,
                                    'hard': True,
                                    'high_confidence_hard': bool(target_level >= 3),
                                    'payment_change': False,
                                    'shape': False,
                                    'delta': False,
                                    'protected': False,
                                    'sender_unique': bool(_pa.sender_ok(from_addr)),
                                },
                                action=target_action,
                                colour=target_colour,
                                may_flag=bool(defer_to_profile_outbox),
                                may_move=False,
                                kind='suspicious',
                                text=alert_text,
                                sender_name=sender_name,
                                suppress_push=False,
                                emit_alert=bool(emit_alert),
                            )
                        bound = bool(res_pa.get('decision_id'))
                        stage2_action_id = res_pa.get('action_id')
                        if defer_to_profile_outbox and stage2_action_id is None:
                            imap_detail = str(res_pa.get('skipped_reason') or 'outbox_skipped')
                            if res_pa.get('legacy_exists'):
                                imap_detail = 'legacy_decision_exists'
                        cur.execute('RELEASE SAVEPOINT sp_vt_late_card')
                    except Exception as exc:
                        with suppress(Exception):
                            cur.execute('ROLLBACK TO SAVEPOINT sp_vt_late_card')
                            cur.execute('RELEASE SAVEPOINT sp_vt_late_card')
                        log.warning('vt_late unified card binding fallback (%s)', type(exc).__name__)
                        if defer_to_profile_outbox:
                            imap_detail = f'outbox_enqueue_error:{type(exc).__name__}'
                            final_status = 'uncertain'
                if emit_alert and not bound and hasattr(store, 'add_decision_alert'):
                    store.add_decision_alert(
                        'suspicious',
                        alert_text,
                        uid=uid,
                        addr=from_addr,
                        mid=expected_mid,
                        source_folder='INBOX',
                        sender_name=sender_name,
                        in_transaction=True,
                    )
                cur.execute(
                    """UPDATE dokimasia.vt_late_escalation
                          SET status = %s,
                              detail = %s,
                              updated_at = now(),
                              applied_at = now()
                        WHERE escalation_id = %s""",
                    (final_status, imap_detail, esc_id),
                )

            if stage2_action_id is not None and box is not None and getattr(store, 'dsn', None):
                with suppress(Exception):
                    _pa.drain(store.dsn, cfg, box)

            results.append({
                'escalation_id': esc_id,
                'status': final_status,
                'detail': imap_detail,
                'host': host,
                'target_level': target_level,
            })

        _release_clean_deferred_vt_deliveries(store, mailbox, cfg=cfg, box=box)
    finally:
        if lock_held:
            with suppress(Exception):
                with _pg_tx(db), db.cursor() as cur:
                    cur.execute('SELECT pg_advisory_unlock(hashtextextended(%s, 0))', (lock_key,))

    return results


def start_deferred_worker(
    cfg,
    dsn: str | None,
    *,
    api_key: str | None = None,
    poll_seconds: float = DEFERRED_POLL_SECONDS,
):
    """Start independent background daemon thread draining paced deferred VT lookups for one mailbox."""
    if not dsn:
        return None
    raw_key = os.environ.get('VIRUSTOTAL_API_KEY', '') if api_key is None else str(api_key or '')
    key = raw_key.strip()
    if not key:
        return None
    mailbox = str(getattr(getattr(cfg, 'imap', None), 'mailbox', '') or '').strip().lower()
    if not mailbox:
        return None

    stop_event = threading.Event()
    wake_event = threading.Event()

    def _run():
        from .store import Store as _Store
        worker_store = None
        try:
            worker_store = _Store(dsn)
            worker_store.mailbox = mailbox
            while not stop_event.is_set():
                try:
                    row = claim_next_deferred_lookup(worker_store.db, mailbox)
                    if row is None:
                        wake_event.wait(timeout=max(1.0, float(poll_seconds)))
                        wake_event.clear()
                        continue
                    res = process_one_deferred_lookup(worker_store, cfg, row, api_key=key)
                    if res.get('status') == 'deferred':
                        wake_event.wait(timeout=max(2.0, float(poll_seconds)))
                        wake_event.clear()
                except Exception as exc:
                    log.warning('vt_deferred worker loop error (%s)', type(exc).__name__)
                    stop_event.wait(timeout=max(5.0, float(poll_seconds)))
        finally:
            if worker_store is not None:
                with suppress(Exception):
                    worker_store.close()

    thread = threading.Thread(
        target=_run,
        name=f'vt-deferred-{mailbox[:24]}',
        daemon=True,
    )
    thread.start()
    return stop_event, wake_event, thread

