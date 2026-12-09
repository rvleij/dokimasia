"""Fase M: Matrix delivery for the dokimasia alert lane over plain HTTP — no E2EE, no SDK.

The alerts used to ride on `@jane`, inside the multiplexed Hermes gateway: a gateway
restart restarted all ten bots, and `@jane` had a history of E2EE device/OTK desync.
`@dokimasia` is a dedicated identity with its OWN sender, so an alert can no longer be
taken down by gateway maintenance, and there is no one-time-key machinery to break —
Matrix encrypts per room, the traffic never leaves this homeserver, and the two DM
rooms are deliberately created WITHOUT `m.room.encryption`.

The sender is the bare client-server API over HTTPS with a Bearer token
(`PUT /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId}`), stdlib only
(`requests` is not installed on this host, and this lane must not add a dependency).

Idempotency: the transaction id is DERIVED from the message, not random. Synapse caches
`(user, device, txn_id)`, so a retried `send()` — a timed-out HTTP call we could not
confirm, a cron tick that re-sends the same alert row — returns the SAME event id
instead of posting a second copy. Callers that legitimately send identical text twice
(the alert flush: one event per alert row) pass their own stable key.

Credentials live in environment variables or the configured secrets env file (0600) and are
read env-first, so a cron child resolves them cleanly:

    DOKIMASIA_MATRIX_USER / DOKIMASIA_MATRIX_ACCESS_TOKEN
    DOKIMASIA_MATRIX_ROOM_<RECIPIENT>

Nothing here ever prints or logs the token: it only ever appears as an HTTP header.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from .baseline import SECRETS_ENV, _dotenv

HOMESERVER_ENV = "DOKIMASIA_MATRIX_HOMESERVER"
DEFAULT_HOMESERVER = ""
USER_ENV = "DOKIMASIA_MATRIX_USER"
TOKEN_ENV = "DOKIMASIA_MATRIX_ACCESS_TOKEN"
ROOM_ENVS: dict[str, str] = {}
RECIPIENTS: dict[str, tuple[str, str]] = {}
TIMEOUT = 25


class MatrixSendError(RuntimeError):
    """A send that did not produce an event id. The message is safe to log."""


class MatrixConfigError(MatrixSendError):
    """Missing/unknown configuration — never falls back to a guessed room or token."""


class MatrixRoutingError(MatrixSendError):
    """Operator-only traffic was explicitly addressed to a non-operator."""


OPERATOR_KINDS = frozenset(('test', 'synthetic', 'acceptance', 'acceptatietest',
                            'deploy', 'deployment', 'health', 'status', 'infra', 'ops'))


def operator_only(text: str, metadata=None, *, test=False, synthetic=False,
                  message_kind=None) -> bool:
    """Envelope markers, never arbitrary words in a genuine mail's subject/body.

    Legacy acceptance prefixes are recognized until all callers carry metadata.
    A real mail about a test, deployment or status is NOT itself an ops message.
    """
    meta = metadata or {}
    if test or synthetic or meta.get('test') or meta.get('synthetic'):
        return True
    if any(str(v or '').strip().lower() in OPERATOR_KINDS
           for v in (message_kind, meta.get('kind'), meta.get('message_kind'), meta.get('purpose'))):
        return True
    head = str(text).lstrip()
    if re.match(r'(?i)^(?:\[dokimasia[ :_-]+(?:test|synthetic|acceptance|deploy|health|status|infra|ops)\b|'
                r'(?:TEST|SYNTHETIC|ACCEPTANCE|DEPLOY|HEALTH|STATUS|INFRA)\s+Dokimasia\b|'
                r'Dokimasia\s+(?:test|synthetic|acceptance|deploy|health|status|infra)\s*[:—-])', head):
        return True
    # Historical synthetic alert emitted by the rollout routing check.
    return bool(re.match(r'^[^\n]*\n📧\s*TEST Dokimasia routering\s*[—-]\s*geen echte dreiging(?:\n|$)', head))


def _operator_target(environ=None) -> str:
    from . import instance as _instance
    if _instance.has_explicit_instance(env=environ):
        inst = _instance.current_instance(env=environ)
        ops = inst.operator_labels
        if not ops:
            raise MatrixRoutingError('no operator mailbox configured for operator-only delivery')
        return inst.mailboxes[ops[0]].alert_recipient
    if RECIPIENTS:
        return next(iter(RECIPIENTS))
    raise MatrixRoutingError('no operator mailbox configured for operator-only delivery')


def _active_recipients(environ=None) -> dict[str, tuple[str, str]]:
    from . import instance as _instance
    if _instance.has_explicit_instance(env=environ):
        inst = _instance.current_instance(env=environ)
        return {
            key: (rec.mxid.strip(), key.capitalize())
            for key, rec in inst.notifications.matrix.recipients.items()
        }
    return dict(RECIPIENTS)


def delivery_target(target, text, metadata=None, *, explicit=False, environ=None):
    """Automatic test/ops delivery goes to the configured operator; explicit owner override fails."""
    if operator_only(text, metadata):
        op = _operator_target(environ=environ)
        if target != op:
            if explicit:
                raise MatrixRoutingError('operator-only message: explicit non-operator delivery refused')
            return op
    return target


def _value(name: str, *, environ=None, secrets_env: str | None = None) -> str:
    """`name` from the process env, then the configured 0600 secrets file — '' when nowhere."""
    environ = os.environ if environ is None else environ
    value = str(environ.get(name, "")).strip()
    if value:
        return value
    if secrets_env is None:
        from . import instance as _instance
        secrets_env = _instance.secrets_file_path(env=environ) or SECRETS_ENV
    return _dotenv(secrets_env, name)


def homeserver(*, environ=None) -> str:
    from . import instance as _instance
    fallback = DEFAULT_HOMESERVER
    if _instance.has_explicit_instance(env=environ):
        inst_hs = _instance.current_instance(env=environ).notifications.matrix.homeserver
        if inst_hs:
            fallback = inst_hs
    return (_value(HOMESERVER_ENV, environ=environ) or fallback).rstrip("/")


def credentials(*, environ=None, secrets_env: str | None = None) -> tuple[str, str]:
    """(user_id, access_token). Both must exist: a half-configured lane must not send."""
    from . import instance as _instance
    u_env, t_env = USER_ENV, TOKEN_ENV
    if _instance.has_explicit_instance(env=environ):
        mcfg = _instance.current_instance(env=environ).notifications.matrix
        u_env = mcfg.user_env or USER_ENV
        t_env = mcfg.token_env or TOKEN_ENV
    user = _value(u_env, environ=environ, secrets_env=secrets_env)
    token = _value(t_env, environ=environ, secrets_env=secrets_env)
    if not token:
        raise MatrixConfigError(f"{t_env} ontbreekt ({secrets_env or SECRETS_ENV})")
    if not user:
        raise MatrixConfigError(f"{u_env} ontbreekt ({secrets_env or SECRETS_ENV})")
    return user, token


def room_for(kind: str, *, environ=None, secrets_env: str | None = None) -> str:
    """The DM room id for a configured recipient. An unknown kind is a config error, not a
    default: alerting the wrong person is the one mistake this lane cannot make."""
    from . import instance as _instance
    key = str(kind or "").strip().lower()
    if _instance.has_explicit_instance(env=environ):
        recips = _instance.current_instance(env=environ).notifications.matrix.recipients
        env_name = recips[key].room_env if (key in recips and recips[key].room_env) else None
    else:
        env_name = ROOM_ENVS.get(key)
    if env_name is None:
        raise MatrixConfigError(
            f"onbekende ontvanger {kind!r}")
    room = _value(env_name, environ=environ, secrets_env=secrets_env)
    if not room:
        raise MatrixConfigError(f"{env_name} ontbreekt ({secrets_env or SECRETS_ENV})")
    return room


def _request(method: str, path: str, *, token: str | None = None, body=None,
             base: str = DEFAULT_HOMESERVER):
    """(status, decoded JSON). HTTP errors come back as data; only transport errors raise."""
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw or b"{}")
    except urllib.error.HTTPError as exc:  # 4xx/5xx carry an M_* errcode body
        try:
            payload = json.loads(exc.read() or b"{}")
        except ValueError:
            payload = {}
        return exc.code, payload
    except urllib.error.URLError as exc:
        raise MatrixSendError(f"matrix onbereikbaar: {exc.reason}") from None


def txn_id(room_id: str, text: str, key: str | None = None) -> str:
    """Deterministic, so a retry of the same message cannot double-send it."""
    seed = "\0".join((room_id, key if key is not None else text)).encode("utf-8")
    return "mg-" + hashlib.sha256(seed).hexdigest()[:40]


def send(room_id: str, text: str, *, txn_key: str | None = None, base: str | None = None,
         environ=None, secrets_env: str | None = None, metadata=None,
         test=False, synthetic=False, message_kind=None, receipt_hook=None, reply_to=None) -> str:
    """`text` as one `m.room.message` event in `room_id`; returns the event id.

    Only a 200 WITH an `event_id` counts as delivered. Anything else raises
    `MatrixSendError` — the alert lane must never mark a row printed on a failed send.
    """
    if not str(room_id or "").strip():
        raise MatrixConfigError("lege room_id")
    if operator_only(text, metadata, test=test, synthetic=synthetic, message_kind=message_kind):
        op = _operator_target(environ=environ)
        if room_id != room_for(op, environ=environ, secrets_env=secrets_env):
            raise MatrixRoutingError('operator-only message: non-operator room refused')
    _, token = credentials(environ=environ, secrets_env=secrets_env)
    base = (base or homeserver(environ=environ)).rstrip("/")
    txn = txn_id(room_id, text, txn_key)
    path = (f"/_matrix/client/v3/rooms/{urllib.parse.quote(room_id, safe='')}"
            f"/send/m.room.message/{txn}")
    body: dict[str, object] = {"msgtype": "m.text", "body": text}
    if reply_to:
        body['m.relates_to'] = {'m.in_reply_to': {'event_id': reply_to}}
    status, payload = _request("PUT", path, token=token, base=base, body=body)
    event_id = payload.get("event_id") if isinstance(payload, dict) else None
    if status == 200 and receipt_hook is not None:
        receipt_hook({'http_status': 200, 'event_id': event_id,
                      'room_id': room_id, 'txn_key': txn_key, 'txn_id': txn})
    if status != 200 or not event_id:
        errcode = payload.get("errcode", status) if isinstance(payload, dict) else status
        error = payload.get("error", "") if isinstance(payload, dict) else ""
        raise MatrixSendError(f"verzenden mislukt ({errcode}: {error})".strip())
    return event_id


def send_to(kind: str, text: str, *, txn_key: str | None = None, base: str | None = None,
            environ=None, secrets_env: str | None = None, metadata=None,
            test=False, synthetic=False, message_kind=None, receipt_hook=None) -> str:
    """Explicit recipient: marked non-mail traffic to a non-operator fails closed."""
    if operator_only(text, metadata, test=test, synthetic=synthetic, message_kind=message_kind):
        op = _operator_target(environ=environ)
        if str(kind or '').strip().lower() != op:
            raise MatrixRoutingError('operator-only message: explicit non-operator delivery refused')
    room_id = room_for(kind, environ=environ, secrets_env=secrets_env)
    return send(room_id, text, txn_key=txn_key, base=base, environ=environ,
                secrets_env=secrets_env, metadata=metadata, test=test,
                synthetic=synthetic, message_kind=message_kind,
                **({'receipt_hook': receipt_hook} if receipt_hook is not None else {}))


def require_private_dm(kind, room, *, environ=None, secrets_env: str | None = None):
    """Check actual membership, not just env labels, before sending identifiers."""
    recips = _active_recipients(environ=environ)
    key = str(kind or '').strip().lower()
    mxid = recips.get(key, ('', ''))[0]
    if not mxid or room != room_for(key, environ=environ, secrets_env=secrets_env):
        raise MatrixRoutingError('decision room changed or unknown')
    sender, token = credentials(environ=environ, secrets_env=secrets_env)
    path = '/_matrix/client/v3/rooms/' + urllib.parse.quote(room, safe='')
    status, data = _request('GET', path + '/joined_members', token=token, base=homeserver(environ=environ))
    members = data.get('joined') if isinstance(data, dict) else None
    if status != 200 or not isinstance(members, dict) or set(members) != {sender, mxid}:
        raise MatrixRoutingError('decision room membership not verified')


def check(*, environ=None, secrets_env: str | None = None) -> list[dict]:
    """Verify, without sending: token, configured rooms, and that they are UNENCRYPTED.

    Each entry: kind, room, sender membership, recipient MXID + its membership,
    encryption state. A room that answers `m.room.encryption` is a hard failure (the
    whole point of this identity is that no megolm session can go bad).
    """
    user, token = credentials(environ=environ, secrets_env=secrets_env)
    base = homeserver(environ=environ)
    status, who = _request("GET", "/_matrix/client/v3/account/whoami", token=token, base=base)
    if status != 200:
        raise MatrixSendError(f"token ongeldig ({status}: {who.get('errcode', '')})")
    whoami = who.get("user_id", "")
    if whoami != user:
        raise MatrixConfigError(f"token hoort bij {whoami}, niet bij {user}")
    recips = _active_recipients(environ=environ)
    out = []
    for kind in recips:
        room = room_for(kind, environ=environ, secrets_env=secrets_env)
        quoted = urllib.parse.quote(room, safe="")
        mxid, _label = recips[kind]
        if not mxid:
            raise MatrixConfigError(f"geen Matrix MXID geconfigureerd voor {kind!r}")
        st_self, self_member = _request(
            "GET", f"/_matrix/client/v3/rooms/{quoted}/state/m.room.member/"
                   f"{urllib.parse.quote(user, safe='')}", token=token, base=base)
        st_them, them_member = _request(
            "GET", f"/_matrix/client/v3/rooms/{quoted}/state/m.room.member/"
                   f"{urllib.parse.quote(mxid, safe='')}", token=token, base=base)
        st_enc, _enc = _request(
            "GET", f"/_matrix/client/v3/rooms/{quoted}/state/m.room.encryption",
            token=token, base=base)
        out.append({
            "kind": kind,
            "room": room,
            "whoami": whoami,
            "sender_membership": self_member.get("membership", f"error {st_self}"),
            "recipient": mxid,
            "recipient_membership": them_member.get("membership", f"absent ({st_them})"),
            "encrypted": st_enc == 200,
            "encryption_http": st_enc,
        })
    return out


def check_ok(rows: list[dict]) -> bool:
    return all(r["sender_membership"] == "join" and not r["encrypted"]
               and r["recipient_membership"] in ("join", "invite") for r in rows)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--check" in argv:
        rows = check()
        for r in rows:
            state = "encrypted=JA (fout)" if r["encrypted"] else f"encrypted=nee ({r['encryption_http']})"
            print(f"{r['kind']:8} {r['room']}  sender={r['sender_membership']}  "
                  f"{r['recipient']}={r['recipient_membership']}  {state}")
        ok = check_ok(rows)
        print(f"whoami={rows[0]['whoami']}  ->  {'OK' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--send" in argv:
        i = argv.index("--send")
        kind = argv[i + 1] if len(argv) > i + 1 else ""
        text = argv[i + 2] if len(argv) > i + 2 else ""
        if not text:
            print("usage: --send <recipient> <text> | --check", file=sys.stderr)
            return 2
        print(send_to(kind, text))
        return 0
    print("usage: python3 -m dokimasia.matrix_send --check | --send <recipient> <text>",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
