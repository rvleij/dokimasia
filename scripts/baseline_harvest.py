#!/usr/bin/env python3
r"""Fase B1/B2: header-only IMAP baseline harvest into PostgreSQL.

One run reads the rolling `--months` window of one or more mailboxes across `--folders` and
fills the BASELINE tables only: dokimasia.msg (one row per Message-ID), dokimasia.msg_copy
(one row per physical copy — where duplicate Message-IDs become visible), dokimasia.dom
(registrable-domain counters, recomputed from msg so re-runs stay exact), dokimasia.contact
(per MAILBOX address skeleton: since Fase B2 keyed (mailbox, addr) — kind stays
'onbekend'/'harvest', Fase C classifies) and dokimasia.cursor (the per-(mailbox, folder)
resumption point). The daemon's ledger (`mail`) is never touched, and dokimasia never writes
to the mailserver: no STORE, no flag changes, no MOVE/COPY/EXPUNGE — SELECT always runs
readonly.

Fase B2 contact policy: every copy carries its folder's class (folder_class: sent, draft,
junk, trash, archive, inbox, other) and its own derived direction. msg_copy.direction is the
per-mailbox truth (msg.direction stays the message-level, first-write-wins hint). A copy in
Junk/Trash feeds only the behavioural counters in_junk/in_trash — never a relation; a copy in
Sent/Drafts credits out_n of its recipients (now backed by stored msg_recip rows, Fase B3);
genuine folders (inbox/archive/other) credit in_n of the sender. All contact counting is
scoped to ONE mailbox, and scripts/rebuild_derived.py recomputes the derivable counters
(out_n included) from the stored rows.

Fase B3 recipients: the To/Cc (and Bcc, when the header carries addresses) of EVERY copy —
sent or inbound — are parsed into individual bare addresses (lowercase, display names
stripped, quoted local parts kept whole) and stored in plain text in msg_recip, one row per
(mailbox, message, address, kind). This is deliberately NOT a hash and is approved by the
owner (Robin, 14-11-2026): mail and database both live on his own infrastructure, real
addresses are what make To-to-From coupling for classification possible, and hashing added
nothing on data that never leaves his servers. msg.to_hash keeps its historical values and
is marked deprecated in schema.sql — it is never read for derivation. The hard limits are
unchanged: the fetch stays `RFC822.SIZE BODY.PEEK[HEADER.FIELDS (...)]` and nothing else,
no message body, no subject (only its normalised subject_key), no attachment names.

Privacy contract (hard): fetch is `RFC822.SIZE BODY.PEEK[HEADER.FIELDS (...)]` and nothing
else — the eleven headers below plus the size item (an envelope item like FLAGS, not a body
section; size is in the privacy allow-list). HEADER.FIELDS PEEK never sets \Seen, no message
body is ever fetched, the Subject is never stored (only its normalised subject_key and the
thread hash) and Message-IDs are stored only as sha256(Message-ID)[:32]. Attachment
filenames (inside Content-Type) are not stored — only the multipart/mixed has_attach
boolean. Flags and labels sit in the privacy allow-list but no baseline column exists for
them, so they are not fetched.

Window: candidates come from the server-side `UID SEARCH SINCE <date>` (internal date), but
the only per-message filter is the Date header, parsed client-side — NEVER a UID range;
robin's Archive holds 37k+ imported pre-2020 mails whose UIDs say nothing about age. A
message with a missing/unparseable Date header cannot prove it is outside the window, so it
is INCLUDED and counted separately (`no_date`; the unparseable subset is `date_broken`).
Message-IDs that are missing/empty get a stable per-copy synthetic id (msg_copy.mid is a NOT
NULL foreign key to msg) and are counted separately (`no_mid`).

Resumption: dokimasia.cursor(mailbox, folder) holds uidvalidity + the last completed UID.
--resume continues after it; a fresh run re-fetches everything but is idempotent: every write
is a PK upsert and contact counters only increment for Message-IDs that did not yet exist in
msg when the run's batch started.
"""
from __future__ import annotations

import argparse
import datetime as dt
import email
import email.header
import email.utils
import hashlib
import imaplib
import os
import re
import socket
import ssl
import sys
import time
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dokimasia.features import registrable_domain  # noqa: E402  (one shared definition)
from dokimasia.imap_client import DualStackIMAP4SSL
from dokimasia.profile_observation import Collector, PILOT, harvest_seen
from dokimasia import instance, relation_facts as rank2
from dokimasia.service_env import mailbox_path

HEADER_FIELDS = ("FROM", "TO", "CC", "BCC", "DATE", "SUBJECT", "MESSAGE-ID",
                 "IN-REPLY-TO", "REFERENCES", "LIST-ID", "CONTENT-TYPE")
# RFC822.SIZE is an envelope item like FLAGS, not a body section: no message content.
# BODY.PEEK never sets \Seen. This exact literal is asserted by the privacy tests.
FETCH_ITEMS = "(RFC822.SIZE BODY.PEEK[HEADER.FIELDS (" + " ".join(HEADER_FIELDS) + ")])"
RELATION_FIELDS = HEADER_FIELDS + ('REPLY-TO', 'AUTO-SUBMITTED', 'PRECEDENCE',
    'LIST-UNSUBSCRIBE', 'LIST-POST', 'RESENT-FROM', 'RESENT-TO', 'RESENT-DATE',
    'RESENT-CC', 'RESENT-BCC', 'RESENT-SENDER', 'RESENT-MESSAGE-ID', 'RETURN-PATH')

BATCH_SIZE = 100
DEFAULT_RATE = 100.0          # messages/second — half of the measured 214/s ceiling
RETRIES = 6                   # transient IMAP failures: backoff 1,2,4,8,16,32s, then give up
RETRY_BACKOFF = (1, 2, 4, 8, 16, 32)
SOCK_TIMEOUT = 45
MONTHS = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_REPLY_PREFIX = re.compile(r"^\s*(?:(?:re|fw|fwd|aw|antw|sv|tr|rép|réf)\s*(?:\[\d+\])?\s*:\s*)+", re.I)
_ENCODED_WORD = re.compile(r"=\?[^\s?]+\?[BbQq]\?[^\s?]*?=")   # RFC2047: =?charset?B/Q?data?=
_MSGID = re.compile(r"<[^<>\s@]+@[^<>\s]+>")
_TOKEN = re.compile(r"[^\W\d_]+", re.UNICODE)     # letters incl. Cyrillic; no digits, no `_`
_UID_SIZE = re.compile(rb"UID (\d+).*?RFC822\.SIZE (\d+)")
_LIST_LINE = re.compile(r'\(([^)]*)\)\s+(?:"([^"]*)"|NIL)\s+(".+"|\S+)\s*$')


class MissingCredentials(RuntimeError):
    """The mailbox or credential is unavailable. Only include safe diagnostics."""


# App-password sources per mailbox, in lookup order. Keep resolved sources private.
KEY_FILES: tuple[Path, ...] = tuple(
    Path(p) for p in (os.environ.get("DOKIMASIA_ENV_FILE", ""),
                      os.environ.get("DOKIMASIA_SECRETS_FILE", "")) if p
)


def _resolve_key_files() -> tuple[Path, ...]:
    """Resolve candidate env/secrets files dynamically at call time (deduplicated)."""
    raw_paths: list[Path] = []
    for env_key in ("DOKIMASIA_ENV_FILE", "DOKIMASIA_SECRETS_FILE"):
        val = os.environ.get(env_key, "").strip()
        if val:
            raw_paths.append(Path(val).expanduser())
    for candidate in KEY_FILES:
        raw_paths.append(Path(candidate).expanduser())
    try:
        if instance.has_explicit_instance():
            inst = instance.current_instance()
            for raw in (instance.env_file_path(inst=inst), instance.secrets_file_path(inst=inst)):
                if raw:
                    raw_paths.append(inst.resolve_path(raw))
    except Exception:
        pass
    seen: set[str] = set()
    out: list[Path] = []
    for p in raw_paths:
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return tuple(out)


def _mailbox_imap(name: str, domain: str = "", *, key_only: bool = False) -> tuple[str, str, dict]:
    """Resolve the same mailbox TOML for both the endpoint and credential reference."""
    raw = name.strip().lower()
    if not instance.has_explicit_instance():
        return raw.split("@", 1)[0], raw if "@" in raw else f"{raw}@{domain}", {}

    try:
        inst = instance.current_instance()
        # Older standalone callers pass only a local part for legacy key lookup.
        # This cannot authorize a target or select a different mailbox's TOML.
        if key_only and "@" not in raw and raw not in inst.mailboxes:
            return raw, "", {}
        label = raw if raw in inst.mailboxes else inst.label_for(raw)
        entry = inst.mailboxes[label]
        if entry.portal_only:
            raise MissingCredentials("skip portal-only mailbox")
        try:
            path = mailbox_path(inst.config_dir, label, os.path.expanduser(entry.config))
        except FileNotFoundError:
            # Legacy instances can supply everything via the environment.
            return label, entry.address, {}
        with path.open("rb") as stream:
            imap = tomllib.load(stream).get("imap", {})
        if not isinstance(imap, dict) or str(imap.get("mailbox", entry.address)).strip().lower() != entry.address:
            raise MissingCredentials(f"skip {label}: invalid or mismatched IMAP configuration")
        return label, entry.address, imap
    except (OSError, KeyError, ValueError, TypeError):
        raise MissingCredentials("skip mailbox: unable to load IMAP configuration") from None


def resolve_imap_target(
    mailbox_or_name: str,
    *,
    imap_host: str = "",
    imap_port: int | None = None,
    imap_domain: str = "",
) -> tuple[str, str, str, int]:
    """Resolve (label, address, host, port) from CLI/env or instance.toml + mailbox TOML."""
    label, address, imap = _mailbox_imap(mailbox_or_name, imap_domain)
    env_host = os.environ.get("DOKIMASIA_IMAP_HOST", "").strip()
    env_port_raw = os.environ.get("DOKIMASIA_IMAP_PORT", "").strip()
    env_port: int | None = None
    if env_port_raw:
        try:
            parsed = int(env_port_raw)
        except ValueError:
            parsed = 0
        if 1 <= parsed <= 65535:
            env_port = parsed

    toml_host = str(imap.get("host", "") or "").strip()
    toml_port = None
    raw_port = imap.get("port")
    if raw_port is not None and not isinstance(raw_port, bool):
        try:
            parsed = int(raw_port)
        except (TypeError, ValueError):
            parsed = 0
        if 1 <= parsed <= 65535:
            toml_port = parsed

    # An inherited provider endpoint must not receive another mailbox's secret.
    final_host = (imap_host or "").strip() or toml_host or env_host
    if imap_port is not None:
        final_port = int(imap_port)
    elif toml_host:
        final_port = toml_port or 993
    else:
        final_port = toml_port or env_port or 993
    return label, address, final_host, final_port


def resolve_imap_key(name: str, *, legacy_only: bool = False) -> tuple[str, str]:
    """Honor configured IMAP references before the legacy per-label convention.

    An unavailable explicit reference must never silently select another credential.
    Keep both the value and the source description out of job logs.
    """
    if legacy_only:
        # A local part alone cannot establish which account owns a TOML secret.
        label, imap = name.strip().lower(), {}
    else:
        label, _, imap = _mailbox_imap(name, key_only=True)
    if "password_env" in imap:
        key_env = imap["password_env"]
        if not isinstance(key_env, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key_env):
            raise MissingCredentials(f"skip {label}: invalid IMAP password_env")
    elif "password_file" in imap:
        try:
            value = Path(imap["password_file"]).expanduser().read_text(encoding="utf-8").strip()
        except (OSError, RuntimeError, TypeError, ValueError):
            value = ""
        if not value:
            raise MissingCredentials(f"skip {label}: IMAP password_file is unavailable or empty")
        return value, "IMAP password_file"
    else:
        key_env = f"DOKIMASIA_{label.upper()}_KEY"
    value = os.environ.get(key_env, "").strip()
    if value:
        return value, f"environment ({key_env})"
    key_files = _resolve_key_files()
    for p in key_files:
        if not p.is_file():
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(rf"\s*{re.escape(key_env)}\s*=\s*(.*?)\s*$", line)
                if m:
                    value = m.group(1).strip('"').strip("'").strip()
                    if value:
                        return value, f"{key_env} ({p})"
        except OSError:
            continue
    if "password_env" in imap:
        raise MissingCredentials(f"skip {label}: configured IMAP password_env is unavailable")
    raise MissingCredentials(
        f"skip {label}: {key_env} is not set in the environment or configured files")


# ===========================================================================
# pure helpers (unit-testable, no I/O)
# ===========================================================================
def months_back(months: int, today: dt.date | None = None) -> dt.date:
    """The `months`-th day before `today`, day-aligned: 2026-11-14 with 12 → 2025-11-14."""
    today = today or dt.date.today()
    year, rem = divmod(today.year * 12 + (today.month - 1) - months, 12)
    return dt.date(year, rem + 1, min(today.day, _days_in_month(year, rem + 1)))


def _days_in_month(year: int, month: int) -> int:
    nxt = dt.date(year + (month == 12), (month % 12) + 1, 1)
    return (nxt - dt.timedelta(days=1)).day


def imap_date(d: dt.date) -> str:
    """The IMAP SEARCH date form, locale-independent: 14-Nov-2025."""
    return f"{d.day:02d}-{MONTHS[d.month]}-{d.year}"


def decode_header_value(raw) -> str:
    """RFC2047-decode one raw header value; tolerate malformed input.

    A raw header that is already non-ASCII without any '=?' encoded word is passed through
    untouched: running it through decode_header would mangle exactly those bytes ('éé'
    became four replacement characters).
    """
    if raw is None:
        return ""
    raw = str(raw)
    try:
        # compat32 hands over >127 bytes as surrogate-escaped text; recover the real UTF-8
        raw = raw.encode("utf-8", "surrogateescape").decode("utf-8")
    except (UnicodeDecodeError, UnicodeEncodeError):
        pass
    try:
        if _ENCODED_WORD.search(raw) or raw.isascii():
            return str(email.header.make_header(email.header.decode_header(raw)))
        return raw.replace("\r", " ").replace("\n", " ")
    except Exception:
        return raw.replace("\r", " ").replace("\n", " ")


def normalise_subject_key(subject: str) -> str:
    """subject_key: lowercase, reply prefixes stripped, digits/punctuation gone, ≤6 tokens.

    Deliberately NO accent folding: 'счёт' must stay one word (NFKD would split it), and the
    letter-pair 'éé' stays intact — token equality, not visual similarity, is the contract.
    """
    return " ".join(_TOKEN.findall(_REPLY_PREFIX.sub("", str(subject or "")).lower())[:6])


def extract_message_ids(value: str) -> list[str]:
    return _MSGID.findall(str(value or ""))


def mid_hash(message_id: str) -> str:
    return hashlib.sha256(message_id.encode("utf-8", "surrogateescape")).hexdigest()[:32]


def stable_thread_hash(subj_key: str, participants: list[str]) -> str:
    """Thread fallback identity: normalised subject + the sorted participant set."""
    blob = f"{subj_key}\x1f{','.join(sorted(participants))}"
    return hashlib.sha256(blob.encode("utf-8", "surrogateescape")).hexdigest()[:32]


def synthetic_mid(mailbox: str, folder: str, uidvalidity: int, uid: int) -> str:
    """Stable per-copy id for a message without a Message-ID (msg_copy.mid references msg)."""
    blob = f"no-mid\x00{mailbox}\x00{folder}\x00{uidvalidity}\x00{uid}"
    return hashlib.sha256(blob.encode("utf-8", "surrogateescape")).hexdigest()[:32]


def parse_date_header(value: str) -> tuple:
    """(UTC datetime | None, date_header_was_present: bool)."""
    raw = (value or "").strip()
    if not raw:
        return None, False
    try:
        when = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None, True
    if when is None:
        return None, True
    return (when.replace(tzinfo=dt.timezone.utc) if when.tzinfo is None
            else when.astimezone(dt.timezone.utc)), True


def parse_list_response(data) -> list[str]:
    """imaplib LIST lines -> folder names (quoted names keep spaces; '/' hierarchy intact)."""
    return [name for _flags, name in parse_list_entries(data)]


def parse_list_entries(data) -> list[tuple[str, str]]:
    """imaplib LIST lines -> (flags, folder-name) pairs — the same matching as
    parse_list_response, for callers that must SEE the flags (the incremental update
    skips \\Noselect parents, which parse_list_response cannot express)."""
    out: list[tuple[str, str]] = []
    for item in (data or []):
        line = b" ".join(x for x in item) if isinstance(item, tuple) else item
        if not line:
            continue
        text = line.decode("utf-8", "replace") if isinstance(line, bytes) else str(line)
        m = _LIST_LINE.search(text)
        if not m:
            continue
        name = m.group(3)
        if name.startswith('"') and name.endswith('"'):
            name = name[1:-1]
        if name:
            out.append((m.group(1) or "", name))
    return out


def parse_fetch_response(data, *, relation=False) -> list[dict]:
    """imaplib UID FETCH data -> [{'uid','size','headers'}]; separators (b')') are skipped."""
    out = []
    entries = data or []
    for index, item in enumerate(entries):
        if not isinstance(item, tuple) or not item:
            continue
        prefix = item[0] if isinstance(item[0], bytes) else str(item[0]).encode("utf-8", "replace")
        literal = item[1] if len(item) > 1 and isinstance(item[1], bytes) else b""
        # Attributes following a literal arrive in a separate bytes entry.
        if index+1 < len(entries) and isinstance(entries[index+1], bytes):
            prefix += b' '+entries[index+1]
        uid = re.search(rb'\bUID (\d+)', prefix, re.I)
        size = re.search(rb'\bRFC822\.SIZE (\d+)', prefix, re.I)
        if uid and size:
            item = {"uid": int(uid[1]), "size": int(size[1]), "headers": literal}
            if relation:
                date = re.search(rb'\bINTERNALDATE "([^"]+)"', prefix, re.I)
                # imaplib.Internaldate2tuple converts to local time; preserve the wire offset.
                try:
                    raw = date[1].decode('ascii') if date else ''
                    day, month, tail = raw.strip().split('-', 2)
                    item['copy_at'] = dt.datetime.strptime(
                        f'{int(day):02d}-{MONTHS.index(month.title()):02d}-{tail}', '%d-%m-%Y %H:%M:%S %z')
                except (ValueError, UnicodeError):
                    item['copy_at'] = None
                flags = re.search(rb'\bFLAGS \(([^)]*)\)', prefix, re.I)
                item['flags'] = set(flags[1].lower().split()) if flags else None
            out.append(item)
    return out


def parse_recipient_values(values: list[str]) -> tuple[list[str], int]:
    """Bare recipient addresses from raw (decoded) header values, plus a skip count.

    Returns (sorted lowercase addresses, number_of_skipped_entries) where a skipped entry
    is a header entry that carried no usable address: an empty group (`undisclosed-recipients:;`),
    a bare display name without an address, or a wholly unparseable value. A token with an
    @ that the stdlib parser loses is salvaged. Display names are dropped — including names
    with commas (`"Doe, Jan" <jan@...>` stays one address, because the stdlib parser reads
    the quoted name as one pair) — and a quoted local part (`"a,b"@host`) is kept whole as
    one address with its quoting stripped.
    """
    out: set[str] = set()
    skipped = 0
    for value in values or ():
        value = str(value or "").replace("\r", " ").replace("\n", " ").strip()
        if not value:
            continue
        try:
            pairs = email.utils.getaddresses([value])
        except Exception:
            pairs = []
        usable = 0
        for _name, addr in pairs:
            addr = (addr or "").strip().lower()
            local, _sep, domain = addr.rpartition("@")
            if local.startswith('"') and local.endswith('"') and len(local) > 1:
                addr = local[1:-1].strip().lower() + "@" + domain   # quoted local part: keep
            if addr and "@" in addr:                                # it whole, quotes stripped
                out.add(addr)
                usable += 1
        if not usable:
            # the stdlib parser found nothing usable in it: salvage @-bearing tokens
            for tok in re.split(r"[;,]+|\s+", value):
                tok = tok.strip().strip("<>,;\"'").lower()
                if tok and "@" in tok:
                    out.add(tok)
                    usable += 1
            if not usable:
                skipped += 1                  # present, but no usable address in it
        else:
            skipped += len(pairs) - usable    # empty groups / address-less entries
    return sorted(out), skipped


def _addresses(values: list[str]) -> list[str]:
    """Lowercased, trimmed, de-duplicated addresses from raw (decoded) header values."""
    return parse_recipient_values(values)[0]


def parse_headers(raw: bytes, *, relation=False) -> dict:
    """Header-only literal -> parsed dict, byte-faithful.

    The literal is unfolded and split by regex instead of routed through
    email.message_from_bytes: compat32 wraps non-ASCII values in a Header object whose
    str() re-encodes them (raw 'éé' came back as replacement characters). Here the raw
    bytes survive to decode_header_value, which recovers UTF-8 and handles RFC2047.
    """
    out = {
        "subject": "", "from_addr": "", "message_id": "", "list_id": "", "content_type": "",
        "to": [], "to_skipped": 0, "cc": [], "cc_skipped": 0, "bcc": [], "bcc_skipped": 0,
        "refs": [], "date": None, "date_present": False, "parse_ok": True,
    }
    try:
        values: dict[str, list[str]] = {}
        unfolded = re.sub(rb"\r?\n[ \t]+", b" ", raw or b"")       # RFC5322 folding
        for line in re.split(rb"\r?\n", unfolded):
            m = re.match(rb"([!-9;-~]+):\s*(.*?)\s*$", line)       # name must be ascprintable
            if m:
                values.setdefault(m.group(1).decode("ascii", "replace").upper(),
                                  []).append(m.group(2).decode("utf-8", "surrogateescape"))

        def allv(field) -> list:
            return values.get(field.upper(), [])

        out["subject"] = re.sub(r"\s+", " ",
                                " ".join(decode_header_value(v) for v in allv("SUBJECT"))).strip()
        from_addrs = _addresses([decode_header_value(v) for v in allv("FROM")])
        out["from_addr"] = from_addrs[0] if from_addrs else ""
        out["to"], out["to_skipped"] = parse_recipient_values(
            [decode_header_value(v) for v in allv("TO")])
        out["cc"], out["cc_skipped"] = parse_recipient_values(
            [decode_header_value(v) for v in allv("CC")])
        out["bcc"], out["bcc_skipped"] = parse_recipient_values(
            [decode_header_value(v) for v in allv("BCC")])
        mids: list[str] = []
        for value in allv("MESSAGE-ID"):
            mids.extend(extract_message_ids(decode_header_value(value)))
        out["message_id"] = mids[0] if mids else ""
        for header in ("IN-REPLY-TO", "REFERENCES"):
            for value in allv(header):
                for mid in extract_message_ids(decode_header_value(value)):
                    if mid not in out["refs"]:
                        out["refs"].append(mid)   # order: In-Reply-To first, then References;
        out["refs"] = out["refs"][-10:]           # nearest ancestor last, oldest trimmed
        out["list_id"] = decode_header_value(allv("LIST-ID")[0]) if allv("LIST-ID") else ""
        out["content_type"] = (decode_header_value(allv("CONTENT-TYPE")[0])
                               if allv("CONTENT-TYPE") else "")
        if allv("DATE"):
            out["date"], out["date_present"] = parse_date_header(decode_header_value(allv("DATE")[0]))
        if relation:
            reply = allv('IN-REPLY-TO')
            reply_to = allv('REPLY-TO')
            auto = allv('AUTO-SUBMITTED')
            precedence = allv('PRECEDENCE')
            from_pairs = email.utils.getaddresses(allv('FROM'))
            to_pairs = email.utils.getaddresses(allv('TO'))
            out.update(mid_unique=len(allv('MESSAGE-ID')) == 1 and bool(rank2.mid(allv('MESSAGE-ID')[0])),
                       from_unique=len(allv('FROM')) == 1 and len(from_pairs) == 1 and
                                   from_pairs[0][1].lower() == out['from_addr'],
                       one_to=len(allv('TO')) == 1 and len(to_pairs) == 1 and
                              bool(out['to']) and to_pairs[0][1].lower() == out['to'][0] and
                              ':' not in re.sub(r'"[^"]*"', '', allv('TO')[0]),
                       extra_recipients=bool(allv('CC') or allv('BCC')),
                       reply_present=bool(reply), references_present=bool(allv('REFERENCES')),
                       exact_parent=rank2.mid(reply[0]) if len(reply) == 1 else None,
                       thread_excluded=bool(
                           re.match(r'^\s*(?:(?:re|aw|antw)\s*:\s*)*(?:fw|fwd|doorst)\s*:', out['subject'], re.I)
                           or (reply_to and (len(reply_to) != 1 or
                               [addr.lower() for _,addr in email.utils.getaddresses(reply_to)] != [out['from_addr']]))
                           or (auto and [s.lower() for s in auto] != ['no'])
                           or any(v.lower() in ('bulk','list','junk','auto_reply') for v in precedence)
                           or any(k.startswith(('LIST-', 'RESENT-')) for k in values)
                           or any(v.strip() == '<>' for v in allv('RETURN-PATH'))
                           or out['content_type'].lower().startswith('multipart/report')
                           or out['from_addr'].partition('@')[0] in ('mailer-daemon','postmaster')))
    except Exception:
        out["parse_ok"] = False
        return out
    return out


def batch_uids(uids: list[int], size: int = BATCH_SIZE) -> list[list[int]]:
    return [uids[i:i + size] for i in range(0, len(uids), size)]


def folder_class(folder: str) -> str:
    """The policy bucket of a folder name (Fase B2): sent, draft, junk, trash, archive,
    inbox, else other. Prefix match per path segment; junk/trash are checked before the
    direction classes, so a copy at any depth under a junk/trash path stays junk/trash,
    while 'Archive/Sent_Archive' still classifies sent (same truth as folder_direction).
    """
    segments = [seg.strip().lower() for seg in re.split(r"[/\\]", str(folder or ""))
                if seg.strip()]
    for name, prefixes in FOLDER_CLASS_RULES:
        if any(seg.startswith(prefixes) for seg in segments):
            return name
    return "other"


# Order of the rules matters: junk and trash are policy-critical (never a relation) and
# win over direction classes; draft/sent decide direction; archive/inbox are plain classes.
FOLDER_CLASS_RULES = (
    ("junk", ("junk", "spam")),
    ("trash", ("trash", "deleted")),
    ("draft", ("draft", "concepten")),
    ("sent", ("sent", "verzonden")),
    ("archive", ("archive",)),
    ("inbox", ("inbox",)),
)


def direction_of_class(folder_class: str) -> str:
    """Per-copy direction (Fase B2): sent/draft copies are outbound, everything else in."""
    return "o" if folder_class in ("sent", "draft") else "i"


def folder_direction(folder: str) -> str:
    """'o' for sent-ish folders (Sent, Sent_Archive, Verzonden items …), else 'i' —
    derived from the folder_class mapping, which is the single source of truth."""
    return direction_of_class(folder_class(folder))


def resolve_message(entry: dict, header: dict, mailbox: str, folder: str, uidvalidity: int,
                    *, direction: str) -> dict:
    """One fetched physical copy -> the msg-row payload plus the copy identity."""
    no_mid = not header["message_id"]
    mid = (synthetic_mid(mailbox, folder, uidvalidity, entry["uid"]) if no_mid
           else mid_hash(header["message_id"]))
    # The thread and legacy recipient digest live on the shared message.
    # Bcc belongs only to the mailbox that actually observed that header.
    visible = sorted({*header["to"], *header["cc"]})
    participants = sorted({a for a in [header["from_addr"], *visible] if a})
    recipients = sorted({*visible, *header["bcc"]})
    # Fase B3: every copy stores its recipients (kind stays attached; Bcc only yields rows
    # when the header actually carries addresses). Inbound copies store their To/Cc too —
    # context ("this mail was addressed to mailbox A AND mailbox B"), while relation evidence
    # stays where it lives: out_n is derived from the sent/draft copies only.
    recips = [(addr, kind) for kind in ("to", "cc", "bcc") for addr in header[kind]]
    return {
        "mid": mid, "no_mid": no_mid, "uid": entry["uid"],
        "sent_at": header["date"], "date_present": header["date_present"],
        "from_addr": header["from_addr"],
        "from_dom": registrable_domain(header["from_addr"].rsplit("@", 1)[-1]
                                       if "@" in header["from_addr"] else ""),
        "to_hash": (hashlib.sha256(",".join(visible).encode()).hexdigest()[:32]
                    if visible else ""),
        "subj_key": normalise_subject_key(header["subject"]),
        "participants": participants, "recipients": recipients, "recips": recips,
        "recip_skipped": (header["to_skipped"] + header["cc_skipped"]
                          + header["bcc_skipped"]),
        "refs": header["refs"],
        "has_attach": "multipart/mixed" in header["content_type"].lower(),
        "is_list": bool(header["list_id"]),
        "size": entry["size"], "direction": direction,
        "folder_class": folder_class(folder),
        "thread": None, "in_reply_to": None,
    }


def bucket_of(folder_class: str) -> str:
    """The four contact-buckets a copy can feed: in, sent, junk, trash (Fase B2).

    'other' folders are genuine inbound (same bucket as inbox/archive): the policy only
    knows the four policy folders — junk and trash never produce relation evidence.
    """
    if folder_class in ("inbox", "archive", "other"):
        return "in"
    if folder_class in ("sent", "draft"):
        return "sent"
    return folder_class                    # 'junk' / 'trash' pass through as buckets


def contact_deltas(msgs: list[dict], existing_buckets: dict[str, set[str]]) -> dict[str, dict]:
    """Per-address counter deltas for one batch of ONE mailbox (Fase B2 bucketing).

    A copy's folder_class decides its bucket; every bucket is credited at most ONCE per
    (mailbox, Message-ID), when its first copy for this mailbox appears:

      in    -> the sender earns in_n+1 (a genuine relation sighting); recipients of the
               copy are recorded as 0/0 sightings
      sent  -> the recipients earn out_n+1: the very same (addr, kind) rows that go into
               msg_recip (To/Cc, plus Bcc when the header carries addresses). Suppressed
               when the same mid already has an 'in' bucket in this mailbox: a received
               mail that a client also duplicated into Sent is not an outbound.
               scripts/rebuild_derived.py re-derives exactly this credit from msg_recip.
      junk  -> the sender earns in_junk+1 (behavioural evidence; never a relation)
      trash -> the sender earns in_trash+1 (behavioural evidence; never a relation)

    existing_buckets maps mid -> the bucket set already credited (from stored copies);
    the caller reads it per mailbox with writer.copy_bucket_classes. Re-running against
    the same copies therefore changes nothing, and --rebuild-derived recomputes exactly
    these in-side buckets from msg_copy while leaving out_n untouched.
    """
    deltas: dict[str, dict] = {}
    credited: dict[str, set[str]] = {mid: set(b) for mid, b in existing_buckets.items()}

    def ensure(addr: str) -> dict:
        return deltas.setdefault(addr, {
            "addr": addr, "dom": registrable_domain(addr.rsplit("@", 1)[-1]),
            "in_n": 0, "out_n": 0, "in_junk": 0, "in_trash": 0,
            "first_seen": None, "last_seen": None})

    def see(addr: str, stamp) -> None:
        if not addr:
            return
        rec = ensure(addr)
        if stamp:
            rec["first_seen"] = (stamp if rec["first_seen"] is None
                                 else min(rec["first_seen"], stamp))
            rec["last_seen"] = (stamp if rec["last_seen"] is None
                                else max(rec["last_seen"], stamp))

    for m in msgs:
        bucket = bucket_of(m["folder_class"])
        seen = credited.setdefault(m["mid"], set())
        if bucket in ("junk", "trash"):
            if bucket in seen:
                continue                       # one Message-ID counts once per (mailbox, bucket)
            seen.add(bucket)
            if m["from_addr"]:
                rec = ensure(m["from_addr"])
                rec[f"in_{bucket}"] += 1
                see(m["from_addr"], m["sent_at"])
        elif bucket == "sent":
            if "sent" in seen or "in" in seen:
                continue                       # a received mail duplicated into Sent: no outbound
            seen.add("sent")
            see(m["from_addr"], m["sent_at"])
            for addr in sorted({a for a, _kind in m["recips"]}):
                if addr:
                    ensure(addr)["out_n"] += 1
                    see(addr, m["sent_at"])
        else:                                  # 'in': genuine relation sighting
            if "in" in seen:
                continue
            seen.add("in")
            for addr in ([m["from_addr"]] if m["from_addr"] else []) + list(m["recipients"]):
                if addr:
                    ensure(addr)["in_n"] += (1 if addr == m["from_addr"] else 0)
                    see(addr, m["sent_at"])
    return deltas


def link_threads(resolved: list[dict], thread_map: dict[str, str], writer) -> None:
    """Thread hash per message: the parent's thread when References/In-Reply-To resolve,
    else f(subj_key, participants). Parent lookup: this run's map first, then the DB —
    both feed the LIVE map, so a parent earlier in the same batch links instantly."""
    if not resolved:
        return
    lookup = dict(thread_map)
    with_refs = [m for m in resolved if m["refs"]]
    if with_refs and writer is not None:
        candidates = sorted({mid_hash(r) for m in with_refs for r in m["refs"]} - set(lookup))
        if candidates:
            lookup.update(writer.parent_threads(candidates))
    thread_map.update(lookup)          # the live map is the single source from here on
    for m in resolved:
        m["in_reply_to"] = mid_hash(m["refs"][-1]) if m["refs"] else ""
        thread = next((thread_map.get(mid_hash(r)) for r in reversed(m["refs"])
                       if thread_map.get(mid_hash(r))), None)
        if thread is None:
            thread = stable_thread_hash(m["subj_key"], m["participants"])
        m["thread"] = thread
        thread_map[m["mid"]] = thread


# ===========================================================================
# IMAP source (read-only)
# ===========================================================================
class ImapSource:
    """Read-only IMAP wrapper: LIST / SELECT(readonly) / UID SEARCH / UID FETCH — nothing else."""

    def __init__(self, host: str, port: int, user: str, password: str,
                 timeout: int = SOCK_TIMEOUT):
        self.host, self.port, self.user = host, int(port), user
        self.password = password             # from DOKIMASIA_<NAME>_KEY; never logged, never argv
        self.timeout = timeout
        self.conn = None
        self.selected = None                 # folder being harvested (for reselect on reconnect)
        self.session_revision = 0

    def start(self) -> None:
        if self.conn is None:
            if not (self.host or "").strip():
                raise RuntimeError(
                    f"IMAP host not configured for {self.user} "
                    "(set --imap-host, DOKIMASIA_IMAP_HOST, or [imap].host in mailbox config)"
                )
            self.conn = DualStackIMAP4SSL(self.host, self.port,
                                          ssl_context=ssl.create_default_context(),
                                          timeout=self.timeout)
            self.conn.login(self.user, self.password)
            self.session_revision += 1

    def _reconnect(self) -> None:
        try:
            if self.conn:
                self.conn.logout()
        except Exception:
            pass
        self.conn = None
        self.start()
        if self.selected is not None:      # a batch was mid-flight: restore the readonly SELECT
            self._call("select", f'"{self.selected}"', readonly=True)

    def close(self) -> None:
        try:
            if self.conn:
                self.conn.logout()
        except Exception:
            pass
        self.conn = None
        self.selected = None

    def _call(self, op: str, *args, **kwargs):
        """Run one IMAP operation; transient failures reconnect and retry with backoff."""
        last: Exception | None = None
        self.start()
        for attempt in range(RETRIES):
            try:
                typ, data = getattr(self.conn, op)(*args, **kwargs)
                if typ == "NO":
                    raise imaplib.IMAP4.error(f"server refused {op}: {data}")
                return typ, data
            except imaplib.IMAP4.abort as exc:      # connection dropped (abort < error): retry
                last = exc
            except imaplib.IMAP4.error:             # protocol refusal (BAD/NO) — not transient
                raise
            except (OSError, socket.timeout, ssl.SSLError, TimeoutError) as exc:
                last = exc
            if attempt + 1 < RETRIES:
                time.sleep(RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)])
                self._reconnect()
        raise ConnectionError(f"IMAP {op} failed after {RETRIES} attempts: {last}")

    def list_folders(self) -> list[str]:
        return parse_list_response(self._call("list")[1])

    def list_folders_detailed(self) -> list[tuple[str, str]]:
        """(flags, name) pairs — the incremental update filters \\Noselect from these."""
        return parse_list_entries(self._call("list")[1])

    def select_folder(self, folder: str) -> tuple[int, int]:
        """(uidvalidity, exists); readonly SELECT = EXAMINE, no flag ever written."""
        self._call("select", f'"{folder}"', readonly=True)
        self.selected = folder             # remembered so a reconnect mid-batch re-selects
        uv = int((self.conn.untagged_responses.get("UIDVALIDITY") or [b"-1"])[-1])
        exists = int((self.conn.untagged_responses.get("EXISTS") or [b"0"])[-1])
        return uv, exists

    def search_since(self, criterion: str) -> list[int]:
        """UID SEARCH SINCE gives the candidate set; the real window filter is the Date header."""
        _, data = self._call("uid", "SEARCH", None, "SINCE", criterion)
        text = data[0] if data and data[0] else b""
        return sorted(int(x) for x in text.split())

    def search_uid_after(self, min_uid: int) -> list[int]:
        """UID SEARCH UID <min>:* — every UID from min upward, for the incremental
        update's cursor path. RFC 3501's reversed-range quirk (a mailbox whose highest
        UID sits BELOW min still answers with that highest UID) is neutralised by the
        CALLER filtering `> min_uid` client-side — never trust the raw answer."""
        _, data = self._call("uid", "SEARCH", None, "UID", f"{int(min_uid)}:*")
        text = data[0] if data and data[0] else b""
        return sorted(int(x) for x in text.split())

    def fetch_uids(self, uids: list[int], *, relation=None) -> list[dict]:
        items = FETCH_ITEMS
        if relation:
            items = ('(RFC822.SIZE INTERNALDATE ' + ('FLAGS ' if relation == 'sent' else '')
                     + 'BODY.PEEK[HEADER.FIELDS (' + ' '.join(RELATION_FIELDS) + ')])')
        return parse_fetch_response(self._call("uid", "FETCH",
                                               ",".join(str(u) for u in uids), items)[1], relation=bool(relation))

    def uidnext(self):
        values = self.conn.untagged_responses.get('UIDNEXT') or []
        return int(values[-1]) if values else None


# ===========================================================================
# PostgreSQL writer. Every write is a PK upsert; counters stay exact across re-runs.
# ===========================================================================
class BaselineWriter:
    """dokimasia.{mailbox,msg,msg_copy,contact,cursor} per batch in one transaction; dom once."""

    # Fase B2 idempotent column migration, applied on EVERY writer open (after schema.sql:
    # a fresh schema already has the new shape and these no-op; the live B1 schema gains them).
    # The contact rekey to (mailbox, addr) deliberately lives in --rebuild-derived only: the
    # legacy global rows (mailbox IS NULL) block the new PRIMARY KEY until they are re-derived.
    MIGRATION_SQL = (
        "ALTER TABLE msg_copy ADD COLUMN IF NOT EXISTS folder_class text",
        "ALTER TABLE msg_copy ADD COLUMN IF NOT EXISTS direction char(1) NOT NULL DEFAULT 'i'",
        "ALTER TABLE contact ADD COLUMN IF NOT EXISTS mailbox text",
        "ALTER TABLE contact ADD COLUMN IF NOT EXISTS in_junk int DEFAULT 0",
        "ALTER TABLE contact ADD COLUMN IF NOT EXISTS in_trash int DEFAULT 0",
    )
    # The folder policy (rel_effective): in_n/out_n only ever carry genuine evidence
    # (inbox/archive/other; sent). junk and trash are behavioural data, never a relation —
    # with Robin's sharpened rule the policy has no conditional left: trash-never too, the
    # reply in Sent is the proof. Fase C builds on this view, not on the raw counters.
    VIEW_SQL = (
        "CREATE OR REPLACE VIEW rel_effective WITH (security_invoker = true) AS "
        "SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, (out_n > 0) AS replied, "
        "last_seen FROM contact"
    )

    # Schema-unqualified relation-v2 bootstrap matching deploy/sql/001-baseline.sql for
    # fresh per-test schemas opened by BaselineWriter where 001-baseline.sql did not run.
    RELATION_V2_SCHEMA = """
    CREATE OR REPLACE FUNCTION relation_activation_v2() RETURNS trigger
        LANGUAGE plpgsql
        AS $$
    BEGIN
        IF NEW.collect IS DISTINCT FROM OLD.collect OR NEW.sent_folder IS DISTINCT FROM OLD.sent_folder THEN
            NEW.activated_at := clock_timestamp();
        END IF;
        RETURN NEW;
    END $$;

    CREATE TABLE IF NOT EXISTS relation_scope_v2 (
        mailbox text NOT NULL PRIMARY KEY,
        sent_folder text NOT NULL,
        collect boolean DEFAULT false NOT NULL,
        shapes boolean DEFAULT false NOT NULL,
        replies boolean DEFAULT false NOT NULL,
        starts boolean DEFAULT false NOT NULL,
        live_nn boolean DEFAULT false NOT NULL,
        activated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
        CONSTRAINT relation_scope_v2_mailbox_email_check CHECK ((mailbox ~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$'::text)),
        CONSTRAINT relation_scope_v2_sent_folder_check CHECK (((btrim(sent_folder) <> ''::text) AND (upper(sent_folder) <> 'INBOX'::text)))
    );
    DROP TRIGGER IF EXISTS relation_scope_activation_v2 ON relation_scope_v2;
    CREATE TRIGGER relation_scope_activation_v2 BEFORE UPDATE ON relation_scope_v2 FOR EACH ROW EXECUTE FUNCTION relation_activation_v2();

    CREATE TABLE IF NOT EXISTS relation_run_v2 (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        mailbox text NOT NULL REFERENCES relation_scope_v2(mailbox),
        folder text NOT NULL,
        source text NOT NULL,
        period bigint NOT NULL,
        uidvalidity bigint NOT NULL,
        floor_uid bigint NOT NULL,
        ceiling_uid bigint NOT NULL,
        scan_start timestamp with time zone NOT NULL,
        measure_start timestamp with time zone NOT NULL,
        ended_at timestamp with time zone,
        processed_at timestamp with time zone,
        state text NOT NULL,
        reason text,
        candidates integer NOT NULL,
        candidate_uids bigint[] DEFAULT '{}'::bigint[] NOT NULL,
        CONSTRAINT relation_run_v2_candidates_check CHECK ((candidates >= 0)),
        CONSTRAINT relation_run_v2_check CHECK ((ceiling_uid >= floor_uid)),
        CONSTRAINT relation_run_v2_check1 CHECK (((state <> ALL (ARRAY['open'::text, 'complete'::text])) OR (candidates = cardinality(candidate_uids)))),
        CONSTRAINT relation_run_v2_check2 CHECK (((ended_at IS NULL) = (state = 'open'::text))),
        CONSTRAINT relation_run_v2_floor_uid_check CHECK ((floor_uid >= 0)),
        CONSTRAINT relation_run_v2_source_check CHECK ((source = ANY (ARRAY['inbox'::text, 'sent'::text, 'other'::text]))),
        CONSTRAINT relation_run_v2_state_check CHECK ((state = ANY (ARRAY['open'::text, 'complete'::text, 'gap'::text, 'anchor'::text]))),
        CONSTRAINT relation_run_v2_uidvalidity_check CHECK ((uidvalidity > 0))
    );

    CREATE TABLE IF NOT EXISTS relation_msg_v2 (
        mailbox text NOT NULL REFERENCES relation_scope_v2(mailbox),
        folder text NOT NULL,
        uidvalidity bigint NOT NULL,
        uid bigint NOT NULL,
        run_id bigint NOT NULL REFERENCES relation_run_v2(id),
        mid text NOT NULL,
        observed_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
        copy_at timestamp with time zone,
        peer text,
        parent text,
        root boolean NOT NULL,
        failure text,
        fingerprint text NOT NULL,
        features jsonb NOT NULL,
        label_state text NOT NULL,
        intent text,
        shape text,
        provenance text,
        abstentions smallint DEFAULT 0 NOT NULL,
        CONSTRAINT relation_msg_v2_check CHECK (((label_state = 'labeled'::text) = ((intent IS NOT NULL) AND (shape IS NOT NULL) AND (provenance IS NOT NULL)))),
        CONSTRAINT relation_msg_v2_label_state_check CHECK ((label_state = ANY (ARRAY['pending'::text, 'labeled'::text, 'onbeslist'::text, 'niet_in_meetbereik'::text, 'onbruikbaar'::text]))),
        PRIMARY KEY (mailbox, folder, uidvalidity, uid)
    );

    CREATE TABLE IF NOT EXISTS relation_work_v2 (
        mailbox text NOT NULL REFERENCES relation_scope_v2(mailbox),
        lane text NOT NULL,
        item text NOT NULL,
        revision bigint DEFAULT 1 NOT NULL,
        done_revision bigint DEFAULT 0 NOT NULL,
        due timestamp with time zone,
        lease_until timestamp with time zone,
        lease_token uuid,
        reason text,
        CONSTRAINT relation_work_v2_lane_check CHECK ((lane = ANY (ARRAY['label'::text, 'embed'::text, 'recompute'::text]))),
        PRIMARY KEY (mailbox, lane, item)
    );

    CREATE TABLE IF NOT EXISTS relation_snapshot_v2 (
        mailbox text NOT NULL REFERENCES relation_scope_v2(mailbox),
        addr text NOT NULL,
        definition_version text NOT NULL,
        revision bigint NOT NULL,
        computed_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
        sources jsonb NOT NULL,
        claims jsonb NOT NULL,
        PRIMARY KEY (mailbox, addr, definition_version, revision)
    );

    CREATE TABLE IF NOT EXISTS relation_call_v2 (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        lane text NOT NULL,
        live_key text UNIQUE,
        reserved_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
        input_tokens integer,
        output_tokens integer,
        result text,
        CONSTRAINT relation_call_v2_check CHECK (((lane = 'live'::text) = (live_key IS NOT NULL))),
        CONSTRAINT relation_call_v2_input_tokens_check CHECK ((input_tokens >= 0)),
        CONSTRAINT relation_call_v2_lane_check CHECK ((lane = ANY (ARRAY['label'::text, 'embed'::text, 'live'::text]))),
        CONSTRAINT relation_call_v2_output_tokens_check CHECK ((output_tokens >= 0)),
        CONSTRAINT relation_call_v2_result_check CHECK ((result = ANY (ARRAY['ok'::text, 'timeout'::text, 'failed'::text])))
    );

    CREATE TABLE IF NOT EXISTS shape_vec_v2 (
        mailbox text NOT NULL REFERENCES relation_scope_v2(mailbox),
        recipe_version text NOT NULL,
        mid text NOT NULL,
        input_digest text NOT NULL,
        embedding vector(1024) NOT NULL,
        created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
        PRIMARY KEY (mailbox, recipe_version, mid, input_digest)
    );

    CREATE TABLE IF NOT EXISTS relation_corpus_v2 (
        run_id bigint NOT NULL REFERENCES relation_run_v2(id),
        recipe_version text NOT NULL,
        published_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
        coverage jsonb NOT NULL,
        PRIMARY KEY (run_id, recipe_version)
    );

    CREATE TABLE IF NOT EXISTS relation_corpus_item_v2 (
        run_id bigint NOT NULL,
        mailbox text NOT NULL,
        recipe_version text NOT NULL,
        mid text NOT NULL,
        input_digest text NOT NULL,
        shape text NOT NULL,
        PRIMARY KEY (run_id, recipe_version, mid),
        FOREIGN KEY (run_id, recipe_version) REFERENCES relation_corpus_v2(run_id, recipe_version),
        FOREIGN KEY (mailbox, recipe_version, mid, input_digest) REFERENCES shape_vec_v2(mailbox, recipe_version, mid, input_digest)
    );

    CREATE TABLE IF NOT EXISTS relation_case_v2 (
        mailbox text NOT NULL REFERENCES relation_scope_v2(mailbox),
        uidvalidity bigint NOT NULL,
        uid bigint NOT NULL,
        definition_version text NOT NULL,
        source_digest text NOT NULL,
        claim jsonb NOT NULL,
        PRIMARY KEY (mailbox, uidvalidity, uid, definition_version)
    );

    DO $$ BEGIN
        IF to_regclass(format('%I.%I', current_schema(), 'relation_call_v2_lane')) IS NULL THEN
            CREATE INDEX relation_call_v2_lane ON relation_call_v2 (lane, reserved_at);
        END IF;
        IF to_regclass(format('%I.%I', current_schema(), 'relation_msg_v2_mid')) IS NULL THEN
            CREATE INDEX relation_msg_v2_mid ON relation_msg_v2 (mailbox, mid);
        END IF;
        IF to_regclass(format('%I.%I', current_schema(), 'relation_msg_v2_parent')) IS NULL THEN
            CREATE INDEX relation_msg_v2_parent ON relation_msg_v2 (mailbox, parent);
        END IF;
        IF to_regclass(format('%I.%I', current_schema(), 'relation_msg_v2_peer')) IS NULL THEN
            CREATE INDEX relation_msg_v2_peer ON relation_msg_v2 (mailbox, peer, copy_at);
        END IF;
        IF to_regclass(format('%I.%I', current_schema(), 'relation_msg_v2_run')) IS NULL THEN
            CREATE INDEX relation_msg_v2_run ON relation_msg_v2 (run_id);
        END IF;
        IF to_regclass(format('%I.%I', current_schema(), 'relation_run_v2_latest')) IS NULL THEN
            CREATE INDEX relation_run_v2_latest ON relation_run_v2 (mailbox, folder, id DESC);
        END IF;
        IF to_regclass(format('%I.%I', current_schema(), 'relation_work_v2_due')) IS NULL THEN
            CREATE INDEX relation_work_v2_due ON relation_work_v2 (lane, due, mailbox, item) WHERE (due IS NOT NULL);
        END IF;
    END $$;
    """

    def __init__(self, dsn: str, schema: str = "dokimasia"):
        if not re.match(r"^[a-z_][a-z0-9_]*$", schema):
            raise ValueError(f"schema name {schema!r} is not a plain identifier")
        import psycopg2
        import psycopg2.extras
        self._psycopg2 = psycopg2
        self._extras = psycopg2.extras
        self.schema = schema
        self.profile_collector = Collector(dsn, PILOT) if schema == 'dokimasia' else None
        self.db = psycopg2.connect(dsn)
        self._t = lambda name: f"{self.schema}.{name}"   # always qualified (Fase A3 lesson)
        try:
            self._apply_schema()
        except BaseException:
            self.db.close()
            raise

    def _apply_schema(self) -> None:
        # CREATE EXTENSION lives in public (search_path = <schema>,public — never <schema>
        # alone, per the Fase A3 lesson). The file is idempotent CREATE IF NOT EXISTS, so
        # re-opening no-ops on the product schema. Tables land in the FIRST schema of the
        # connection's search_path: `dokimasia` by role default, or the t_<uuid> namespace a
        # test pins with options=-c search_path=t_x,public.
        with self.db, self.db.cursor() as cur:
            cur.execute("SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')")
            if not cur.fetchone()[0]:
                cur.execute("SELECT to_regclass(format('%I.%I', current_schema(), 'msg_copy')) IS NOT NULL")
                if not cur.fetchone()[0]:
                    raise RuntimeError("schema not migrated; run `python -m dokimasia.migrate` as owner first")
                return
        from dokimasia.store import SCHEMA_FILE, run_schema_startup

        schema_sql = SCHEMA_FILE.read_text(encoding="utf-8")

        def apply(cur):
            cur.execute(schema_sql)
            cur.execute("SELECT to_regclass(format('%I.%I', current_schema(), 'relation_scope_v2'))")
            if cur.fetchone()[0] is None:
                cur.execute(self.RELATION_V2_SCHEMA)
            for statement in self.MIGRATION_SQL:
                cur.execute(statement)
            # Backfill per-copy folder_class from the folder NAME (the python mapping in
            # FOLDER_CLASS_RULES is the single source of truth — no second copy in SQL),
            # then re-derive every direction from it. Both are idempotent: a second open
            # rewrites exactly the same values.
            cur.execute("SELECT DISTINCT folder FROM msg_copy WHERE folder_class IS NULL")
            folders = [row[0] for row in cur.fetchall()]
            if folders:
                cur.executemany("UPDATE msg_copy SET folder_class = %s "
                                "WHERE folder = %s AND folder_class IS NULL",
                                [(folder_class(f), f) for f in folders])
            cur.execute("UPDATE msg_copy SET direction = "
                        "CASE folder_class WHEN 'sent' THEN 'o' WHEN 'draft' THEN 'o' "
                        "ELSE 'i' END")
            cur.execute("ALTER TABLE msg_copy ALTER COLUMN folder_class SET NOT NULL")
            cur.execute(self.VIEW_SQL)
            # Standalone owner schemas lack the profile block FK. Leave the
            # migrated cleanup view and its additional guard intact.
            cur.execute("SELECT to_regclass(format('%I.%I', current_schema(), 'contact_harvest_cleanup'))")
            if cur.fetchone()[0] is None:
                cur.execute("""CREATE VIEW contact_harvest_cleanup AS
                    SELECT mailbox, addr FROM contact
                    WHERE kind_source = 'harvest' AND kind = 'onbekend'
                      AND approved_by IS NULL AND approved_at IS NULL
                      AND in_n = 0 AND out_n = 0 AND in_junk = 0 AND in_trash = 0""")
        run_schema_startup(self.db, apply)

    # --- reads ------------------------------------------------------------
    def known_mids(self, mids: list[str]) -> set[str]:
        if not mids:
            return set()
        with self.db.cursor() as cur:
            cur.execute(f"SELECT mid FROM {self._t('msg')} WHERE mid = ANY(%s)", (mids,))
            return {r[0] for r in cur.fetchall()}

    def parent_threads(self, mids: list[str]) -> dict[str, str]:
        if not mids:
            return {}
        with self.db.cursor() as cur:
            cur.execute(f"SELECT mid, thread FROM {self._t('msg')} WHERE mid = ANY(%s)", (mids,))
            return {r[0]: r[1] for r in cur.fetchall()}

    def copy_bucket_classes(self, mailbox: str, mids: list[str]) -> dict[str, set[str]]:
        """The contact-buckets already credited for these Message-IDs in ONE mailbox,
        read from this mailbox's own stored copies (mid -> bucket set). The per-mailbox
        scope is the Fase B2 fix: a mid harvested in another mailbox must not mute the
        recipient's own first-contact sighting."""
        unique = sorted({mid for mid in mids})
        if not unique:
            return {}
        with self.db.cursor() as cur:
            cur.execute(f"SELECT mid, folder_class FROM {self._t('msg_copy')} "
                        "WHERE mailbox = %s AND mid = ANY(%s)", (mailbox, unique))
            out: dict[str, set[str]] = {}
            for mid, cls in cur.fetchall():
                out.setdefault(mid, set()).add(bucket_of(cls))
        return out

    def get_cursor(self, mailbox: str, folder: str) -> tuple[int, int] | None:
        with self.db.cursor() as cur:
            cur.execute(f"SELECT uidvalidity, last_uid FROM {self._t('cursor')} "
                        "WHERE mailbox=%s AND folder=%s", (mailbox, folder))
            row = cur.fetchone()
            return (int(row[0]), int(row[1])) if row else None

    def cursor_mailboxes(self) -> list[str]:
        """The mailboxes the baseline actually covers — the cursor table is the truth of
        coverage (Fase F5a's default --mailbox set), never a hardcoded name list."""
        with self.db.cursor() as cur:
            cur.execute(f"SELECT DISTINCT mailbox FROM {self._t('cursor')} "
                        "WHERE mailbox IS NOT NULL ORDER BY 1")
            return [r[0] for r in cur.fetchall()]

    def heartbeat_cursor(self, mailbox: str, folder: str, uidvalidity: int) -> bool:
        """Touch cursor.updated_at WITHOUT moving last_uid — the harvester's heartbeat
        (the Fase F7 freshness decision reads max(updated_at) and a quiet mailbox must
        not read as a stale one). Guarded on uidvalidity so a server-side UIDVALIDITY
        reset between this run's read and this write can never be papered over: the
        heartbeat then misses and the NEXT run takes the date-floor path. Row-precise
        (WHERE mailbox+folder), one short transaction, no lock on any daemon table."""
        with self.db.cursor() as cur:
            cur.execute(f"UPDATE {self._t('cursor')} SET updated_at=now() "
                        "WHERE mailbox=%s AND folder=%s AND uidvalidity=%s",
                        (mailbox, folder, uidvalidity))
            touched = cur.rowcount > 0
        self.db.commit()
        return touched

    # --- backfill reads (Fase B3): msg_copy drives the re-fetch, no cursor guessing -------
    def distinct_copy_mailboxes(self) -> list[str]:
        with self.db.cursor() as cur:
            cur.execute(f"SELECT DISTINCT mailbox FROM {self._t('msg_copy')} "
                        "WHERE mailbox IS NOT NULL ORDER BY 1")
            return [r[0] for r in cur.fetchall()]

    def copies_for_backfill(self, mailbox: str, only_classes: list[str] | None = None
                            ) -> list[dict]:
        """Every stored copy of one mailbox as (folder, uidvalidity, uid, mid, folder_class),
        ascending by uid — the re-fetch plan. `only_classes` (=None: all classes) narrows it
        to specific folder_classes."""
        t_copy = self._t("msg_copy")
        sql = (f"SELECT folder, uidvalidity, uid, mid, folder_class FROM {t_copy} "
               "WHERE mailbox = %s")
        args: list = [mailbox]
        if only_classes:
            sql += " AND folder_class = ANY(%s)"
            args.append(list(only_classes))
        with self.db.cursor() as cur:
            cur.execute(sql + " ORDER BY folder, uidvalidity, uid", args)
            return [dict(folder=r[0], uidvalidity=int(r[1]), uid=int(r[2]), mid=r[3],
                         folder_class=r[4]) for r in cur.fetchall()]

    # --- writes -----------------------------------------------------------
    def ensure_mailbox(self, addr: str, owner: str) -> None:
        with self.db.cursor() as cur:
            cur.execute(f"INSERT INTO {self._t('mailbox')}(addr, owner, enabled) "
                        "VALUES(%s,%s,true) "
                        "ON CONFLICT (addr) DO UPDATE SET owner=EXCLUDED.owner", (addr, owner))
        self.db.commit()

    def reset_cursor(self, mailbox: str, folder: str) -> None:
        """The server's uidvalidity changed: every stored UID for the folder is meaningless."""
        with self.db.cursor() as cur:
            cur.execute(f"INSERT INTO {self._t('cursor')}(mailbox,folder,uidvalidity,last_uid) "
                        "VALUES(%s,%s,0,0) ON CONFLICT (mailbox, folder) DO UPDATE SET "
                        "uidvalidity=0, last_uid=0, updated_at=now()", (mailbox, folder))
        self.db.commit()

    def write_batch(self, *, mailbox: str, folder: str, uidvalidity: int, last_uid: int,
                    msgs: list[dict], copies: list[tuple], contacts: dict[str, dict],
                    recips: list[tuple] | None = None, relation_run=None, relation_rows=()) -> None:
        """msg + msg_copy + msg_recip + contact deltas + cursor in ONE transaction (crash =
        nothing half).

        Copies carry their folder's policy class; the per-copy direction is derived from it
        in the same INSERT (sent/draft -> 'o', everything else 'i'). msg.direction stays the
        message-level, first-write-wins hint — the truth per mailbox is msg_copy.direction.
        `recips` are (mid, addr, kind) rows for the batch's copies, upserted idempotently
        within the source mailbox. Contact rows are keyed (mailbox, addr):
        every counter in a contact row belongs to exactly one mailbox; `dom` and the dom
        TABLE stay global."""
        t_msg, t_copy = self._t("msg"), self._t("msg_copy")
        t_contact, t_cursor = self._t("contact"), self._t("cursor")
        t_recip = self._t("msg_recip")
        try:
            with self.db.cursor() as cur:
                cur.execute(
                    "SELECT to_regprocedure('dokimasia.upsert_mailbox_msg("
                    "text,text,bigint,bigint,text,text,text,timestamptz,text,text,"
                    "text,text,text,boolean,boolean,integer,text,boolean)') IS NOT NULL"
                )
                use_rls_rpc = bool(cur.fetchone()[0]) and self.schema == "dokimasia"
                if use_rls_rpc and copies:
                    msg_by_mid = {m["mid"]: m for m in msgs}
                    rpc_rows = []
                    for c_mb, c_folder, c_uv, c_uid, c_mid, c_fclass, c_dir in copies:
                        m = msg_by_mid.get(c_mid) or {}
                        rpc_rows.append((
                            c_mb, c_folder, int(c_uv), int(c_uid), c_mid, c_fclass, c_dir,
                            m.get("sent_at"), m.get("from_addr"), m.get("from_dom"),
                            m.get("to_hash"), m.get("subj_key"), m.get("thread"),
                            bool(m.get("has_attach", False)), bool(m.get("is_list", False)),
                            m.get("size"), m.get("in_reply_to"), True,
                        ))
                    self._extras.execute_batch(
                        cur,
                        "SELECT dokimasia.upsert_mailbox_msg("
                        "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        rpc_rows,
                    )
                    if recips:
                        self._extras.execute_batch(
                            cur,
                            "SELECT dokimasia.upsert_mailbox_msg_recip(%s,%s,%s,%s)",
                            [(mailbox, r_mid, r_addr, r_kind) for r_mid, r_addr, r_kind in recips],
                        )
                else:
                    self._extras.execute_batch(cur, f"INSERT INTO {t_msg}"
                        "(mid,sent_at,from_addr,from_dom,to_hash,subj_key,thread,has_attach,is_list,"
                        "size,direction,in_reply_to) VALUES"
                        "(%(mid)s,%(sent_at)s,%(from_addr)s,%(from_dom)s,%(to_hash)s,%(subj_key)s,"
                        "%(thread)s,%(has_attach)s,%(is_list)s,%(size)s,%(direction)s,"
                        "%(in_reply_to)s) "
                        "ON CONFLICT (mid) DO UPDATE SET sent_at=EXCLUDED.sent_at, "
                        "from_addr=EXCLUDED.from_addr, from_dom=EXCLUDED.from_dom, "
                        "to_hash=EXCLUDED.to_hash, subj_key=EXCLUDED.subj_key, "
                        "thread=EXCLUDED.thread, has_attach=EXCLUDED.has_attach, "
                        "is_list=EXCLUDED.is_list, size=EXCLUDED.size, "
                        "direction=COALESCE(msg.direction, EXCLUDED.direction), "
                        "in_reply_to=EXCLUDED.in_reply_to", msgs)
                    if copies:
                        self._extras.execute_batch(cur, f"INSERT INTO {t_copy}"
                            "(mailbox,folder,uidvalidity,uid,mid,folder_class,direction) "
                            "VALUES(%s,%s,%s,%s,%s,%s,%s) "
                            "ON CONFLICT (mailbox,folder,uidvalidity,uid) DO UPDATE SET "
                            "mid=EXCLUDED.mid, folder_class=EXCLUDED.folder_class, "
                            "direction=EXCLUDED.direction", copies)
                    if recips:
                        self._extras.execute_batch(cur, f"INSERT INTO {t_recip}"
                            "(mailbox, mid, addr, kind) VALUES(%s,%s,%s,%s) "
                            "ON CONFLICT (mailbox, mid, addr, kind) DO NOTHING",
                            [(mailbox, *row) for row in recips])
                if contacts:
                    rowset = [{**rec, "mailbox": mailbox} for rec in contacts.values()]
                    self._extras.execute_batch(cur, f"INSERT INTO {t_contact}"
                        "(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,"
                        "in_n,out_n,in_junk,in_trash) "
                        "VALUES(%(mailbox)s,%(addr)s,%(dom)s,'onbekend','harvest',"
                        "%(first_seen)s,%(last_seen)s,%(in_n)s,%(out_n)s,%(in_junk)s,"
                        "%(in_trash)s) "
                        "ON CONFLICT (mailbox, addr) DO UPDATE SET "
                        "dom=COALESCE(contact.dom, EXCLUDED.dom), "
                        "first_seen=LEAST(contact.first_seen, EXCLUDED.first_seen), "
                        "last_seen=GREATEST(contact.last_seen, EXCLUDED.last_seen), "
                        "in_n=contact.in_n+EXCLUDED.in_n, out_n=contact.out_n+EXCLUDED.out_n, "
                        "in_junk=contact.in_junk+EXCLUDED.in_junk, "
                        "in_trash=contact.in_trash+EXCLUDED.in_trash, "
                        "kind=contact.kind, kind_source=contact.kind_source",
                        rowset)
                if relation_run is not None:
                    rank2.record(cur, mailbox, folder, uidvalidity, relation_run, relation_rows)
                cur.execute(f"INSERT INTO {t_cursor}(mailbox, folder, uidvalidity, last_uid) "
                            "VALUES(%s,%s,%s,%s) ON CONFLICT (mailbox, folder) DO UPDATE SET "
                            "uidvalidity=EXCLUDED.uidvalidity, last_uid=GREATEST("
                            f"{t_cursor}.last_uid, EXCLUDED.last_uid), updated_at=now()",
                            (mailbox, folder, uidvalidity, last_uid))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def write_recip_batch(self, rows: list[tuple], *, mailbox: str) -> int:
        """Upsert (mid, addr, kind) recipient rows in ONE transaction; returns the actually
        inserted count (a replay of the same copies inserts nothing again)."""
        if not rows:
            return 0
        t_recip = self._t("msg_recip")
        try:
            with self.db.cursor() as cur:
                if self.schema == "dokimasia":
                    cur.execute(
                        "SELECT to_regprocedure('dokimasia.upsert_mailbox_msg_recip(text,text,text,text)') IS NOT NULL"
                    )
                    if cur.fetchone()[0]:
                        inserted = 0
                        for r_mid, r_addr, r_kind in rows:
                            cur.execute(
                                "SELECT dokimasia.upsert_mailbox_msg_recip(%s,%s,%s,%s)",
                                (mailbox, r_mid, r_addr, r_kind),
                            )
                            if cur.fetchone()[0]:
                                inserted += 1
                        self.db.commit()
                        return inserted
                cur.execute(f"SELECT count(*) FROM {t_recip}")
                before = int(cur.fetchone()[0])
                self._extras.execute_batch(
                    cur, f"INSERT INTO {t_recip}(mailbox, mid, addr, kind) VALUES(%s,%s,%s,%s) "
                    "ON CONFLICT (mailbox, mid, addr, kind) DO NOTHING",
                    [(mailbox, *row) for row in rows])
                cur.execute(f"SELECT count(*) FROM {t_recip}")
                inserted = int(cur.fetchone()[0]) - before
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return inserted

    def recompute_dom(self) -> int:
        """dom counters derive from msg; monotonic under isolated mailbox RLS."""
        with self.db.cursor() as cur:
            cur.execute(f"INSERT INTO {self._t('dom')}(dom, first_seen, last_seen, n) "
                        f"SELECT from_dom, min(sent_at), max(sent_at), count(*) "
                        f"FROM {self._t('msg')} WHERE from_dom <> '' GROUP BY from_dom "
                        "ON CONFLICT (dom) DO UPDATE SET "
                        "first_seen=LEAST(dom.first_seen, EXCLUDED.first_seen), "
                        "last_seen=GREATEST(dom.last_seen, EXCLUDED.last_seen), "
                        "n=GREATEST(dom.n, EXCLUDED.n)")
            cur.execute(f"SELECT count(*) FROM {self._t('dom')}")
            n = int(cur.fetchone()[0])
        self.db.commit()
        return n

    def close(self) -> None:
        try:
            self.db.close()
        except Exception:
            pass


# ===========================================================================
# the harvest
# ===========================================================================
def new_stats() -> dict:
    return {"candidates": 0, "fetched": 0, "parse_fail": 0, "in_window": 0, "out_window": 0,
            "no_date": 0, "date_broken": 0, "no_mid": 0, "new_msg": 0, "copies": 0,
            "new_contacts": 0, "batches": 0, "dupe_mids": 0, "extra_copies": 0,
            "recip_rows": 0, "recip_skipped": 0}


def harvest_folder(src, mailbox: str, folder: str, window: dt.date, writer,
                   *, months: int = 12, max_messages: int = 0,
                   rate: float = DEFAULT_RATE, resume: bool = False,
                   thread_map: dict | None = None, batch_size: int = BATCH_SIZE,
                   today: dt.date | None = None) -> dict:
    """One folder, end to end. Returns the folder's own counters; writes nothing on dry-run
    (writer None) and, with `max_messages`, stops at that many processed messages.

    `today` pins the clock the SEARCH cutoff is derived from; left None it is read once here
    (production behaviour unchanged), never re-read per folder.
    """
    thread_map = thread_map if thread_map is not None else {}
    fl = new_stats()
    direction = folder_direction(folder)
    cutoff = months_back(months, today)             # the same day-aligned window, once
    uv, exists = src.select_folder(folder)
    print(f"[{mailbox}] {folder}: exists={exists} uidvalidity={uv} "
          f"direction={'out' if direction == 'o' else 'in'}", flush=True)
    if exists == 0:
        print(f"[{mailbox}] {folder}: empty — nothing to harvest", flush=True)
        return fl
    uids = src.search_since(imap_date(cutoff))
    fl["candidates"] = len(uids)
    old = None
    if resume and writer is not None:
        old = writer.get_cursor(mailbox, folder)
        if old:
            old_uv, old_uid = old
            if old_uv != uv:
                writer.reset_cursor(mailbox, folder)
                print(f"[{mailbox}] {folder}: uidvalidity changed {old_uv}->{uv}; cursor "
                      "reset", flush=True)
            elif old_uid:
                skipped = len([u for u in uids if u <= old_uid])
                uids = [u for u in uids if u > old_uid]
                print(f"[{mailbox}] {folder}: resume after uid={old_uid} (skipping "
                      f"{skipped} already-harvested UIDs)", flush=True)
    batches = batch_uids(uids, batch_size)
    print(f"[{mailbox}] {folder}: SINCE {imap_date(cutoff)} -> {len(uids)} "
          f"candidates in {len(batches)} batches", flush=True)
    mid_counts: dict[str, int] = {}
    for bi, chunk in enumerate(batches, 1):
        if max_messages and fl["fetched"] >= max_messages:
            print(f"[{mailbox}] {folder}: limit reached at {fl['fetched']} messages; stopping",
                  flush=True)
            break
        if max_messages:
            chunk = chunk[:max_messages - fl["fetched"]]
        t0 = time.monotonic()
        entries = src.fetch_uids(chunk)
        if old and old[0] == uv and old[1] > 0 and folder.upper() != 'INBOX':
            harvest_seen(writer, mailbox, folder, uv, entries, candidate_type=folder_class(folder))
        resolved = []
        for entry in entries:
            header = parse_headers(entry["headers"])
            if not header["parse_ok"]:
                fl["parse_fail"] += 1
                header = parse_headers(b"")     # keep the copy, lose the content, do not crash
            m = resolve_message(entry, header, mailbox, folder, uv, direction=direction)
            resolved.append((entry, m))
        in_window: list[tuple[dict, dict]] = []
        for entry, m in resolved:
            if m["mid"] not in mid_counts:
                mid_counts[m["mid"]] = 0
            mid_counts[m["mid"]] += 1
            if m["no_mid"]:
                fl["no_mid"] += 1
            if m["sent_at"] is None:
                fl["no_date"] += 1                # cannot prove it is outside the window: keep
                if m["date_present"]:
                    fl["date_broken"] += 1
                in_window.append((entry, m))
            elif m["sent_at"].date() >= window:
                in_window.append((entry, m))
            else:
                fl["out_window"] += 1
        msgs = [(entry, m) for entry, m in in_window]
        link_threads([m for _e, m in msgs], thread_map, writer)
        known: set[str] = set()
        contacts: dict[str, dict] = {}
        rows: list[dict] = []
        copies: list[tuple] = []
        if writer is not None:
            known = writer.known_mids([m["mid"] for _e, m in msgs])
            rows = [{"mid": m["mid"], "sent_at": m["sent_at"], "from_addr": m["from_addr"],
                     "from_dom": m["from_dom"], "to_hash": m["to_hash"], "subj_key": m["subj_key"],
                     "thread": m["thread"], "has_attach": m["has_attach"], "is_list": m["is_list"],
                     "size": m["size"], "direction": m["direction"],
                     "in_reply_to": m["in_reply_to"]} for _e, m in msgs]
            # per-mailbox bucket state (Fase B2): what THIS mailbox has already credited
            existing = writer.copy_bucket_classes(mailbox, [m["mid"] for _e, m in msgs])
            contacts = contact_deltas([m for _e, m in msgs], existing)
            copies = [(mailbox, folder, uv, e["uid"], m["mid"], m["folder_class"],
                       direction_of_class(m["folder_class"])) for e, m in msgs]
            # Fase B3: the recipients of every in-window copy, stored plaintext; the
            # per-message (mid, addr, kind) set is the unit — duplicate copies of the same
            # Message-ID contribute rows once within this mailbox (PK dedupe).
            recips = sorted({(m["mid"], addr, kind)
                             for _e, m in msgs for addr, kind in m["recips"]})
            fl["recip_skipped"] += sum(m["recip_skipped"] for _e, m in msgs)
            writer.ensure_mailbox(mailbox, mailbox.split("@")[0])
            writer.write_batch(mailbox=mailbox, folder=folder, uidvalidity=uv,
                               last_uid=max(chunk), msgs=rows, copies=copies,
                               contacts=contacts, recips=recips)
            fl["recip_rows"] += len(recips)
            fl["new_msg"] += len({m["mid"] for _e, m in msgs if m["mid"] not in known})
            fl["copies"] += len(copies)
            fl["new_contacts"] += len(contacts)
        counted = len(msgs)
        fl["in_window"] += counted
        fl["fetched"] += counted
        fl["batches"] += 1
        elapsed = time.monotonic() - t0
        if rate and elapsed < counted / rate:
            time.sleep(counted / rate - elapsed)      # stay at ~`rate` msg/s, far under the
        mode = "written" if writer is not None else "counted (dry-run)"  # measured 214/s ceiling
        print(f"[{mailbox}] {folder} batch {bi}/{len(batches)}: {counted} {mode}", flush=True)
    fl["dupe_mids"] = sum(1 for n in mid_counts.values() if n > 1)
    fl["extra_copies"] = sum(n - 1 for n in mid_counts.values() if n > 1)
    return fl


def harvest_mailbox(src, mailbox: str, folder_names: list[str], window: dt.date, writer,
                    *, months: int = 12, limit: int = 0, rate: float = DEFAULT_RATE,
                    resume: bool = False, thread_map: dict | None = None,
                    today: dt.date | None = None) -> dict:
    """The requested folders of one mailbox over one connection. A folder failure marks the
    run failed but the remaining folders still get their shot.

    `today` (None → the real clock) is read once for the whole mailbox so every folder's
    SEARCH cutoff comes from the same instant; tests pass a fixed date and never race midnight.
    """
    stats = new_stats()
    folder_stats: dict[str, dict] = {}
    thread_map = thread_map if thread_map is not None else {}
    for folder in folder_names:
        if limit and stats["fetched"] >= limit:
            print(f"[{mailbox}] --limit {limit} reached; skipping {folder}", flush=True)
            break
        fl = harvest_folder(src, mailbox, folder, window, writer, months=months,
                            max_messages=(limit - stats["fetched"]) if limit else 0,
                            rate=rate, resume=resume, thread_map=thread_map, today=today)
        for k, v in fl.items():
            stats[k] = stats.get(k, 0) + v
        folder_stats[folder] = fl
        print(f"[{mailbox}] {folder}: candidates={fl['candidates']} in-window={fl['in_window']} "
              f"out-window={fl['out_window']} no-mid={fl['no_mid']} no-date={fl['no_date']} "
              f"new-msg={fl['new_msg']} copies={fl['copies']} "
              f"recip-rows={fl['recip_rows']} (skipped {fl['recip_skipped']})", flush=True)
        if limit and stats["fetched"] >= limit:
            print(f"[{mailbox}] --limit {limit} reached; stopping folder walk", flush=True)
            break
    stats["folders"] = folder_stats
    return stats


# ===========================================================================
# Fase B3 recipient backfill: re-fetch the headers of stored copies by UID, no re-harvest
# ===========================================================================
def new_backfill_stats() -> dict:
    return {"copies": 0, "fetched": 0, "matched": 0, "mid_mismatch": 0, "vanished": 0,
            "uid_dead": 0, "folder_missing": 0, "parse_fail": 0, "recip_rows": 0,
            "recip_new": 0, "addrs_skipped": 0, "no_recip": 0, "batches": 0}


def backfill_mailbox_recipients(src, mailbox: str, writer,
                                *, only_classes: list[str] | None = None,
                                rate: float = DEFAULT_RATE,
                                batch_size: int = BATCH_SIZE) -> dict:
    """Re-fetch EVERY stored copy's headers by UID (folder+uid come from msg_copy; no cursor
    guessing) and fill msg_recip. Writes msg_recip rows only — msg and msg_copy are never
    touched, so no duplicates can appear. Idempotent: rows are (mid, addr, kind) upserts and
    a copy whose re-fetched Message-ID no longer matches its stored mid is SKIPPED, not
    written to, counted as mid_mismatch (reporting it honestly is required, silently
    guessing would poison out_n)."""
    stats = new_backfill_stats()
    plan = writer.copies_for_backfill(mailbox, only_classes)
    stats["copies"] = len(plan)
    if not plan:
        print(f"[{mailbox}] backfill: nothing to do", flush=True)
        return stats
    groups: dict[str, list[dict]] = {}
    for row in plan:
        groups.setdefault(row["folder"], []).append(row)
    classes = ",".join(sorted(only_classes)) if only_classes else "all classes"
    print(f"[{mailbox}] backfill: {len(plan)} copies across {len(groups)} folders ({classes})",
          flush=True)
    present = set(src.list_folders())
    for folder, rows in sorted(groups.items()):
        if folder not in present:
            print(f"[{mailbox}] backfill {folder}: folder NOT on the server — "
                  f"{len(rows)} copies skipped", flush=True)
            stats["folder_missing"] += len(rows)
            continue
        uv_now, exists = src.select_folder(folder)
        live, dead = [], []
        for row in rows:
            (live if row["uidvalidity"] == uv_now else dead).append(row)
        if dead:                                  # that uid space has since been reset
            stats["uid_dead"] += len(dead)
            print(f"[{mailbox}] backfill {folder}: {len(dead)} copies carry a stale "
                  f"uidvalidity (server now {uv_now}) — skipped", flush=True)
        lookup: dict[int, dict] = {r["uid"]: r for r in live}
        batches = batch_uids(sorted(lookup), batch_size)
        print(f"[{mailbox}] backfill {folder}: {len(lookup)} uids in {len(batches)} batches",
              flush=True)
        for bi, chunk in enumerate(batches, 1):
            t0 = time.monotonic()
            by_uid = {e["uid"]: e for e in src.fetch_uids(chunk)}
            rows_out: list[tuple] = []
            for uid in chunk:
                row = lookup[uid]
                entry = by_uid.get(uid)
                if entry is None:                 # vanished between SELECT and FETCH
                    stats["vanished"] += 1
                    continue
                stats["fetched"] += 1
                header = parse_headers(entry["headers"])
                if not header["parse_ok"]:
                    stats["parse_fail"] += 1
                    continue                      # no usable headers: no recipient rows
                mid = (synthetic_mid(mailbox, folder, row["uidvalidity"], uid)
                       if not header["message_id"]
                       else mid_hash(header["message_id"]))
                if mid != row["mid"]:
                    stats["mid_mismatch"] += 1    # that UID holds another message now
                    continue
                stats["matched"] += 1
                recips = [(mid, addr, kind) for kind in ("to", "cc", "bcc")
                          for addr in header[kind]]
                stats["addrs_skipped"] += (header["to_skipped"] + header["cc_skipped"]
                                           + header["bcc_skipped"])
                if recips:
                    rows_out.extend(recips)
                else:
                    stats["no_recip"] += 1        # header exists but lists no address
            inserted = 0
            if rows_out:
                rows_out = sorted(set(rows_out))   # (mid, addr, kind) set: one row per key
                stats["recip_rows"] += len(rows_out)
                inserted = writer.write_recip_batch(rows_out, mailbox=mailbox)
            stats["recip_new"] += inserted
            stats["batches"] += 1
            elapsed = time.monotonic() - t0
            if rate and elapsed < len(chunk) / rate:
                time.sleep(len(chunk) / rate - elapsed)
            print(f"[{mailbox}] backfill {folder} batch {bi}/{len(batches)}: "
                  f"{len(chunk)} copies, {len(rows_out)} recip rows "
                  f"({inserted} new)", flush=True)
    print(f"[{mailbox}] backfill summary: copies={stats['copies']} fetched={stats['fetched']} "
          f"matched={stats['matched']} recip_rows={stats['recip_rows']} "
          f"(new {stats['recip_new']}) without-usable-recipient={stats['no_recip']} "
          f"unparseable-recipient-entries={stats['addrs_skipped']} "
          f"mid_mismatch={stats['mid_mismatch']} vanished={stats['vanished']} "
          f"stale-uids={stats['uid_dead']} missing-folders={stats['folder_missing']} "
          f"parse_fail={stats['parse_fail']} batches={stats['batches']}", flush=True)
    for label, hit in (("mismatching Message-IDs", stats["mid_mismatch"]),
                       ("vanished between SELECT and FETCH", stats["vanished"]),
                       ("copies with a stale uidvalidity", stats["uid_dead"]),
                       ("copies in a folder the server no longer lists", stats["folder_missing"]),
                       ("copies whose headers did not parse", stats["parse_fail"])):
        if hit:
            print(f"[{mailbox}] DEVIATION: {hit} {label} — no recipient rows written "
                  "for those copies", flush=True)
    return stats


def run_backfill(args, name: str, writer) -> dict:
    label, address, host, port = resolve_imap_target(
        name, imap_host=args.imap_host, imap_port=args.imap_port, imap_domain=args.imap_domain
    )
    password, _ = resolve_imap_key(label)
    src = ImapSource(host=host, port=port, user=address, password=password)
    try:
        return backfill_mailbox_recipients(src, address, writer,
                                           only_classes=args.only_classes_list,
                                           rate=args.rate)
    finally:
        src.close()


def run_mailbox(args, name: str, writer, thread_map: dict) -> dict:
    today = dt.date.today()          # one clock read: SEARCH cutoff and Date filter agree
    label, address, host, port = resolve_imap_target(
        name, imap_host=args.imap_host, imap_port=args.imap_port, imap_domain=args.imap_domain
    )
    password, _ = resolve_imap_key(label)
    src = ImapSource(host=host, port=port, user=address, password=password)
    try:
        folders = src.list_folders()
        print(f"[{address}] LIST found {len(folders)} folders: {', '.join(folders)}", flush=True)
        wanted = [f.strip() for f in args.folders.split(",") if f.strip()]
        missing = [f for f in wanted if f not in folders]
        if missing:
            print(f"[{address}] requested folders not on the server: {', '.join(missing)}",
                  flush=True)
        todo = [f for f in wanted if f in folders]
        if not todo:
            print(f"[{address}] none of the requested folders exist; nothing harvested", flush=True)
            return new_stats()
        return harvest_mailbox(src, address, todo,
                               months_back(args.months, today), writer, months=args.months,
                               limit=args.limit, rate=args.rate, resume=args.resume,
                               thread_map=thread_map, today=today)
    finally:
        src.close()


def print_summary(stats: dict, mailbox: str, elapsed: float) -> None:
    per_s = (stats["fetched"] / elapsed) if elapsed else 0.0
    print(f"[{mailbox}] summary: candidates={stats['candidates']} fetched={stats['fetched']} "
          f"new_msg={stats['new_msg']} copies={stats['copies']} dupe_mids={stats['dupe_mids']} "
          f"extra_copies={stats['extra_copies']} no_mid={stats['no_mid']} "
          f"no_date={stats['no_date']} (unparseable {stats['date_broken']}) "
          f"out_window={stats['out_window']} batches={stats['batches']} "
          f"recip_rows={stats['recip_rows']} (skipped {stats['recip_skipped']}) "
          f"elapsed={elapsed:.1f}s rate={per_s:.0f}/s", flush=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="harvest RFC2047 header metadata of the rolling "
                                             "window into the dokimasia baseline tables")
    ap.add_argument("--mailbox", default="primary",
                    help="mailbox name(s), comma-separated (e.g. alice@example.com)")
    ap.add_argument("--months", type=int, default=12, help="rolling window in months")
    ap.add_argument("--folders", default="INBOX,Sent,Sent_Archive",
                    help="comma-separated folder names, validated against LIST")
    ap.add_argument("--limit", type=int, default=0, help="hard cap on processed messages (smoke)")
    ap.add_argument("--dry-run", action="store_true", help="count and print; write nothing")
    ap.add_argument("--resume", action="store_true",
                    help="continue after dokimasia.cursor per (mailbox, folder)")
    ap.add_argument("--backfill-recipients", action="store_true",
                    help="Fase B3 mode: no mailbox listing/SINCE-window — re-fetch the stored "
                         "msg_copy headers by UID (no cursor guessing) and fill "
                         "dokimasia.msg_recip. Reads no counter tables; msg/msg_copy untouched.")
    ap.add_argument("--only-classes", default="",
                    help="Fase B3 mode: comma list of folder_classes to re-fetch; default "
                         "covers every stored copy (sent,draft,junk,trash,archive,inbox,other)")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN",
                    help="env var holding the DSN (never the DSN itself as an argument)")
    ap.add_argument("--schema", default="dokimasia", help="only used by tests")
    ap.add_argument("--imap-host", default="")
    ap.add_argument("--imap-port", type=int, default=None)
    ap.add_argument("--imap-domain", default=os.environ.get("DOKIMASIA_IMAP_DOMAIN", ""))
    ap.add_argument("--rate", type=float, default=DEFAULT_RATE, help="msg/s ceiling")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    print(f"fetch spec: {FETCH_ITEMS}", flush=True)
    writer = None
    args.only_classes_list = None
    if args.dry_run:
        if args.backfill_recipients:
            print("error: --backfill-recipients cannot dry-run: the fetch plan comes out "
                  "of msg_copy, which only a DSN can read", file=sys.stderr)
            return 2
        print("DRY-RUN: nothing will be written (no database access at all)", flush=True)
    else:
        dsn = os.environ.get(args.dsn_env, "")
        if not dsn:
            print(f"error: env var {args.dsn_env} is not set; the DSN is handed over by name, "
                  "never as a CLI argument (or use --dry-run for a write-free count)",
                  file=sys.stderr)
            return 2
        try:
            writer = BaselineWriter(dsn, schema=args.schema)
        except Exception as exc:
            print(f"error: could not open the baseline database: {type(exc).__name__}",
                  file=sys.stderr)
            return 2
        if args.backfill_recipients:
            classes = [c.strip().lower() for c in args.only_classes.split(",") if c.strip()]
            known = {name for name, _p in FOLDER_CLASS_RULES} | {"other"}
            unknown = [c for c in classes if c not in known]
            if unknown:
                print(f"error: unknown folder_class values: {', '.join(unknown)} "
                      f"(known: {', '.join(sorted(known))})", file=sys.stderr)
                return 2
            args.only_classes_list = classes or None
    names = [n.strip().lower() for n in args.mailbox.split(",") if n.strip()]
    if args.backfill_recipients and names == ["all"]:
        # every mailbox that has copies in the store: no manual list, no guessing
        names = writer.distinct_copy_mailboxes()
        print(f"backfill mailboxes discovered from msg_copy: {', '.join(names)}", flush=True)
    thread_map: dict[str, str] = {}
    harvested: dict[str, dict] = {}
    failed: list[str] = []
    skipped: list[str] = []
    try:
        for name in names:
            try:
                stats = (run_backfill(args, name, writer) if args.backfill_recipients
                         else run_mailbox(args, name, writer, thread_map))
                harvested[name] = stats
                if not args.backfill_recipients:
                    _, address, _, _ = resolve_imap_target(
                        name, imap_host=args.imap_host, imap_port=args.imap_port, imap_domain=args.imap_domain
                    )
                    print_summary(stats, address, time.monotonic() - t0)
            except MissingCredentials as exc:
                print(str(exc), flush=True)
                skipped.append(name)
            except Exception as exc:
                print(f"error: mailbox {name} failed: {type(exc).__name__}", flush=True)
                failed.append(name)
        if writer is not None and harvested and not args.backfill_recipients:
            print(f"dom recomputed from msg: {writer.recompute_dom()} domains", flush=True)
    except KeyboardInterrupt:
        print("interrupted: everything committed so far is durable; re-run with --resume "
              "to continue where the cursor left off", flush=True)
        return 130
    finally:
        if writer is not None:
            writer.close()
    if skipped:
        print("skipped mailboxes (no credentials): " + ", ".join(skipped), flush=True)
    if failed:
        print(f"failed mailboxes: {', '.join(failed)}", flush=True)
        return 1
    if not harvested:
        print("nothing was harvested (credentials missing for every requested mailbox)",
              flush=True)
        return 2
    print(f"run complete: {sum(s['fetched'] for s in harvested.values())} messages processed "
          f"in {time.monotonic() - t0:.1f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
