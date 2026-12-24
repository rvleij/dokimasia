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


RECOVERY_TOKEN_TTL_S = 900
_RECOVERY_TOKEN_RE = re.compile(
    r'^v1\.([0-9]{1,12})\.([0-9]{1,18})\.([0-9]{1,6})\.([0-9a-f]{64})\.([0-9a-f]{32})\Z'
)


def _recovery_mac(key: bytes, principal, mailbox: str, exp_epoch: int, policy_id: int, count: int, state_digest: str) -> str:
    framed = json.dumps(
        [
            principal.issuer,
            principal.provider,
            principal.subject,
            mailbox,
            exp_epoch,
            policy_id,
            count,
            state_digest,
        ],
        separators=(',', ':'),
    ).encode('utf-8')
    return hmac.new(key, b'dokimasia:recovery-review:v1\0' + framed, hashlib.sha256).hexdigest()[:32]


def mint_recovery_token(
    key,
    *,
    principal,
    mailbox: str,
    policy_id: int,
    count: int,
    state_digest: str,
    now: float | None = None,
    ttl_s: int = RECOVERY_TOKEN_TTL_S,
) -> str:
    """Mint a compact (~125-byte) expiring HMAC review token bound to principal, mailbox, policy, count, and digest."""
    keys = _iter_keys(key)
    if not keys:
        raise ValueError('portal session key required')
    if not re.fullmatch(r'[0-9a-f]{64}', str(state_digest or '')):
        raise ValueError('invalid recovery state digest')
    ts = int(time.time() if now is None else now)
    exp = ts + max(1, int(ttl_s))
    pid = int(policy_id)
    cnt = int(count)
    if pid < 0 or cnt < 0:
        raise ValueError('invalid recovery policy_id or count')
    mac = _recovery_mac(keys[0], principal, mailbox, exp, pid, cnt, state_digest)
    return f'v1.{exp}.{pid}.{cnt}.{state_digest}.{mac}'


def verify_recovery_token(
    key,
    token: str,
    *,
    principal,
    mailbox: str,
    now: float | None = None,
) -> tuple[str, dict | None]:
    """Verify a compact recovery review token. Returns (status, payload_or_None) with status in ok|expired|invalid."""
    if not isinstance(token, str) or not token.isascii():
        return 'invalid', None
    m = _RECOVERY_TOKEN_RE.fullmatch(token.strip())
    if not m:
        return 'invalid', None
    exp = int(m[1])
    policy_id = int(m[2])
    count = int(m[3])
    state_digest = m[4]
    sig = m[5]
    keys = _iter_keys(key)
    if not keys or not any(
        hmac.compare_digest(sig, _recovery_mac(k, principal, mailbox, exp, policy_id, count, state_digest))
        for k in keys
    ):
        return 'invalid', None
    ts = int(time.time() if now is None else now)
    if ts > exp:
        return 'expired', None
    return 'ok', {
        'exp': exp,
        'policy_id': policy_id,
        'count': count,
        'state_digest': state_digest,
    }

