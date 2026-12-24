"""Signed double-submit CSRF, scoped to the fresh portal principal and form."""
import hashlib
import hmac
import json
import re
import secrets
import time

COOKIE = '__Host-dokimasia-csrf'
PLAIN_COOKIE = 'dokimasia-csrf'
LOGIN_COOKIE = '__Host-dokimasia-login-csrf'
PLAIN_LOGIN_COOKIE = 'dokimasia-login-csrf'
MAX_AGE = 1800
LOGIN_MAX_AGE = 600


def _cookie_name(secure: bool = True) -> str:
    return COOKIE if secure else PLAIN_COOKIE


def _login_cookie_name(secure: bool = True) -> str:
    return LOGIN_COOKIE if secure else PLAIN_LOGIN_COOKIE


def _mac(key, principal, stamp, nonce):
    framed = json.dumps([principal.issuer, principal.provider, principal.subject, stamp, nonce]).encode()
    return hmac.new(key, b'decision-csrf-v1\0' + framed, hashlib.sha256).hexdigest()


def _login_mac(key, stamp, nonce):
    framed = json.dumps([stamp, nonce]).encode()
    return hmac.new(key, b'decision-login-csrf-v1\0' + framed, hashlib.sha256).hexdigest()


def issue(key, principal, *, now=None):
    stamp, nonce = str(int(time.time() if now is None else now)), secrets.token_hex(24)
    return '.'.join((stamp, nonce, _mac(key, principal, stamp, nonce)))


def cookie_header(token, *, secure: bool = True):
    name = _cookie_name(secure)
    sec = ' Secure;' if secure else ''
    return f'{name}={token}; Path=/;{sec} HttpOnly; SameSite=Strict; Max-Age={MAX_AGE}'


def clear_cookie_header(*, secure: bool = True):
    name = _cookie_name(secure)
    sec = ' Secure;' if secure else ''
    return f'{name}=; Path=/;{sec} HttpOnly; SameSite=Strict; Max-Age=0'


def _extract_cookie(headers, cookie_name: str) -> str | None:
    candidates = []
    for line in headers.get_all('Cookie', []):
        for part in line.split(';'):
            name, _, value = part.strip().partition('=')
            if name.strip() == cookie_name:
                candidates.append(value)
    if len(candidates) != 1 or not re.fullmatch(r'[0-9]{1,12}\.[0-9a-f]{48}\.[0-9a-f]{64}', candidates[0]):
        return None
    return candidates[0]


def _iter_keys(key):
    if isinstance(key, (bytes, bytearray)):
        return (bytes(key),)
    return tuple(bytes(k) for k in key if k)


def current(key, principal, headers, *, now=None, secure: bool = True):
    raw = _extract_cookie(headers, _cookie_name(secure))
    if raw is None:
        return None
    stamp, nonce, digest = raw.split('.')
    age = (time.time() if now is None else now) - int(stamp)
    if 0 <= age < MAX_AGE and any(
        hmac.compare_digest(digest, _mac(k, principal, stamp, nonce)) for k in _iter_keys(key)
    ):
        return raw
    return None


def valid(key, principal, headers, form_token, *, now=None, secure: bool = True):
    token = current(key, principal, headers, now=now, secure=secure)
    return bool(token and isinstance(form_token, str) and form_token.isascii() and hmac.compare_digest(token, form_token))


def issue_login(key, *, now=None):
    stamp, nonce = str(int(time.time() if now is None else now)), secrets.token_hex(24)
    return '.'.join((stamp, nonce, _login_mac(key, stamp, nonce)))


def login_cookie_header(token, *, secure: bool = True):
    name = _login_cookie_name(secure)
    sec = ' Secure;' if secure else ''
    return f'{name}={token}; Path=/;{sec} HttpOnly; SameSite=Strict; Max-Age={LOGIN_MAX_AGE}'


def clear_login_cookie_header(*, secure: bool = True):
    name = _login_cookie_name(secure)
    sec = ' Secure;' if secure else ''
    return f'{name}=; Path=/;{sec} HttpOnly; SameSite=Strict; Max-Age=0'


def valid_login(key, headers, form_token, *, now=None, secure: bool = True):
    raw = _extract_cookie(headers, _login_cookie_name(secure))
    if raw is None:
        return False
    stamp, nonce, digest = raw.split('.')
    age = (time.time() if now is None else now) - int(stamp)
    if not (
        0 <= age < LOGIN_MAX_AGE
        and any(hmac.compare_digest(digest, _login_mac(k, stamp, nonce)) for k in _iter_keys(key))
    ):
        return False
    return bool(isinstance(form_token, str) and form_token.isascii() and hmac.compare_digest(raw, form_token))
