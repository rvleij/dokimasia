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
from urllib.parse import urlsplit, urlunsplit

from .features import extract_links

log = logging.getLogger('dokimasia.virustotal')
BASE = 'https://www.virustotal.com/api/v3/'
HOST_TTL = 7 * 86400
URL_TTL = 86400
MAX_HOSTS = 3
TIMEOUT = 2.0
_POOL = ThreadPoolExecutor(max_workers=MAX_HOSTS, thread_name_prefix='vt-get')
_SLOTS = threading.BoundedSemaphore(MAX_HOSTS)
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


def lookup(msg, store, *, own_domain='', api_key=None, now=None, extra_hosts=()):
    """At most three host GETs, parallel, no sleeps/retries; cached on later mails.

    Dry-run callers must opt in explicitly with a disposable store. The main daemon
    never calls this during --dry-run. Exceptions fail open with a bounded log (no URLs).
    """
    key = os.environ.get('VIRUSTOTAL_API_KEY', '') if api_key is None else api_key
    if not key:
        return []
    now = time.time() if now is None else float(now)
    hosts = []
    for link in extract_links(msg, include_plain=True):
        if len(hosts) >= MAX_HOSTS:
            break
        host = public_host(link['href'])
        if host and host not in hosts and not (own_domain and (host == own_domain or host.endswith('.' + own_domain))):
            hosts.append(host)
        if len(hosts) >= MAX_HOSTS:
            break
    # A proposal must never displace an existing link reputation lookup. If
    # the bounded three-host budget is full, defer the candidate (fail closed).
    for value in extra_hosts:
        if len(hosts) >= MAX_HOSTS:
            break
        host = public_host('https://' + value)
        if host and host not in hosts and not (own_domain and (host == own_domain or host.endswith('.' + own_domain))):
            hosts.append(host)
    results = []
    futures = {}
    try:
        while not _LATE_QUOTA.empty():
            stamp = _LATE_QUOTA.get_nowait()
            try:
                store.vt_record_outcome('quota', now=stamp)
            except Exception:
                _LATE_QUOTA.put(stamp)
                raise
        for host in hosts:
            cached = store.vt_cached(host, now=now)
            if cached is not None:
                results.append(dict(cached, cached=True))
                continue
            if not _SLOTS.acquire(blocking=False):
                results.append({'host': host, 'status': 'busy'})
                store.vt_metric('busy')
                log.warning('virustotal coverage: busy')
                continue
            try:
                status = store.vt_reserve(now=now)
            except BaseException:
                _SLOTS.release()
                raise
            if status != 'ok':
                _SLOTS.release()
                results.append({'host': host, 'status': status})
                store.vt_metric(status)
                log.warning('virustotal coverage: %s', status)
                continue
            futures[_submit(host, key)] = host
        if futures:
            done, _ = wait(futures, timeout=TIMEOUT)
            for future, host in futures.items():
                result = future.result() if future in done else {'host': host, 'status': 'timeout'}
                results.append(result)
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
        return results
    except Exception as exc:
        # No exception strings: they may contain transport request headers/PII.
        log.warning('virustotal unavailable: %s', type(exc).__name__)
        try:
            store.vt_metric('unavailable')
        except Exception:
            pass  # a failed ledger cannot persist its own coverage counter
        return results
