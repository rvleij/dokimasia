#!/usr/bin/env python3
"""IBAN scan: measurement only, read-only over IMAP, no database, no bodies on disk.

Question this answers before anyone builds IBAN identity or an IBAN floor: is the data even
there? How many of Robin's correspondents have a recurring IBAN, and how often does an IBAN
change? The scan therefore reports per correspondent, per mailbox, over a six month window:

  * correspondents with >= 1 IBAN, with >= 2 messages, with >= 2 DIFFERENT IBANs, and with
    >= 2 messages but exactly one IBAN (the population the floor would protect today);
  * the single-message senders it must exclude (Robin's rule: one message is not a
    relationship) and how many IBANs that rule throws away;
  * Junk and Trash counted separately, never folded into the relationship numbers.

Validation is the EXISTING `dokimasia.bills.valid_iban` — the mod-97 check that already guards
the digest — so this scan and the daemon cannot disagree about what an IBAN is. Nothing is
written to the ledger, nothing is flagged, moved or expunged: every SELECT is read-only and
every fetch is BODY.PEEK[], so the unread state stays the human's.

Privacy: message bodies live in memory for the duration of one parse and are never written.
The JSON keeps the correspondent address (the point of the exercise) but only a MASKED IBAN
(first four + last four) plus a SHA-256 fingerprint, so "is this the same account as before"
is answerable without a payment file on disk.

    export DOKIMASIA_DSN=...                      # not used; the scan never opens the DB
    set -a; . ./.env; set +a
    python3 scripts/iban_scan.py [--mailbox robin] [--months 6] [--dry-run] [--no-state]

Resumable: per (mailbox, folder, UIDVALIDITY) the last finished UID is checkpointed in
--state-file; rerunning after an interruption continues instead of starting over. Deleting the
state file re-scans from scratch.
"""
from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import hashlib
import json
import os
import pathlib
import re
import sys
import time
from dataclasses import dataclass, field

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dokimasia.bills import valid_iban          # the existing mod-97 validator: no second regex
from dokimasia.features import body_text, parse_message

HOST, PORT = os.environ.get("DOKIMASIA_IMAP_HOST", ""), int(os.environ.get("DOKIMASIA_IMAP_PORT", "993"))
MAILBOXES = ("primary",)
ENV_PATH = pathlib.Path(os.environ.get("DOKIMASIA_SECRETS_FILE", "/config/.env"))
STATE_DEFAULT = pathlib.Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state")) / "iban_scan_state.json"
MAX_MESSAGES = 15000          # hard stop: if the window is bigger than this, report instead
BATCH = 50                    # messages per FETCH command
MAX_CMDS_PER_SEC = 100.0      # throttle: never more than 100 IMAP commands per second
BODY_CHARS = 40000            # generous: an IBAN often sits deep in quoted history

# IBAN as printed: country + 2 check digits, then 4-char groups, optionally space or dash
# separated (NL91 ABNA 0417 1643 00). Deliberately permissive — `valid_iban` is the judge,
# this pattern only decides which substrings are worth handing to it.
CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]{2}[ ]?\d{2}(?:[ \-]?[A-Za-z0-9]{4}){2,7}(?:[ \-]?[A-Za-z0-9]{1,4})?"
    r"(?![A-Za-z0-9])"
)

JUNK_FLAG = "\\Junk"
TRASH_FLAG = "\\Trash"
DRAFT_FLAG = "\\Drafts"
SENT_FLAG = "\\Sent"


# --------------------------------------------------------------------------- pure helpers
def classify_folder(name: str, flags: str = "") -> str:
    """Where a folder's mail belongs in this measurement.

    'main'  relationship evidence (INBOX, Sent, Archive and its subfolders, AI Reviewed, …)
    'junk'  counted separately, never relationship evidence
    'trash' counted separately, never relationship evidence
    'skip'  drafts and templates: not correspondence in either direction

    Flags win over names because a mailbox may rename or nest its folders; the name test is
    the fallback for servers that omit the special-use flags (this one sometimes does).
    """
    f, n = (flags or "").upper(), (name or "").lower()
    if DRAFT_FLAG.upper() in f or "draft" in n or "template" in n:
        return "skip"
    if JUNK_FLAG.upper() in f or "junk" in n or "spam" in n:
        return "junk"
    if TRASH_FLAG.upper() in f or "trash" in n or "prullenbak" in n or "deleted" in n:
        return "trash"
    return "main"


def is_sent_folder(name: str, flags: str = "") -> bool:
    f, n = (flags or "").upper(), (name or "").lower()
    return SENT_FLAG.upper() in f or n == "sent" or n.endswith("/sent") or "sent_archive" in n


def _clean_iban(raw: str) -> str:
    return re.sub(r"[\s\-]", "", raw or "").upper()


# IBAN countries from the ISO 13616 registry with their fixed total length. A pre-filter, not a
# validator: `valid_iban` still decides. It exists because the six month sample showed 25 of 120
# archived mails carrying an "IBAN-shaped" token and exactly one real IBAN — base64 fragments
# ("AA05…84AE") and Dutch words ("JA21", "OP18") all pass a 2-letters-2-digits shape and about
# one in 97 of them survives mod-97 by chance. No IBAN is issued by country AA or FE.
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
    "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
    "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
    "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29,
    "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24,
    "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26,
    "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}


def plausible_iban(iban: str) -> bool:
    """Right country and right length for that country, before the checksum is even asked.

    Keeps the measurement from counting random tokens as accounts. A country outside the
    registry is not an IBAN, whatever its mod-97 says.
    """
    iban = _clean_iban(iban)
    length = IBAN_LENGTHS.get(iban[:2])
    return length is not None and len(iban) == length and valid_iban(iban)


def extract_ibans(text: str) -> set[str]:
    """Every IBAN in `text` that passes the daemon's own validator, normalised, deduped.

    Two passes over the same text: as-is, and with newlines flattened to single spaces, because
    a four-group IBAN is routinely wrapped across a line by the sending client ("NL91 ABNA\\n
    0417 1643 00"). Flattening to a space keeps token boundaries intact — stripping the break
    outright would glue "IBAN" onto "NL91" and lose the match.
    """
    out: set[str] = set()
    for variant in (text or "", (text or "").replace("\r", " ").replace("\n", " ")):
        for match in CANDIDATE.finditer(variant):
            iban = _clean_iban(match.group(0))
            if plausible_iban(iban):
                out.add(iban)
    return out


def iban_fingerprint(iban: str) -> str:
    return hashlib.sha256(_clean_iban(iban).encode()).hexdigest()[:16]


def mask_iban(iban: str) -> str:
    """First four and last four only — enough to recognise, not enough to pay."""
    iban = _clean_iban(iban)
    return f"{iban[:4]}…{iban[-4:]}" if len(iban) > 8 else iban[:2] + "…"


PDF_CT = "application/pdf"


def has_pdf_attachment(msg) -> bool:
    """Is the IBAN probably inside an attachment we deliberately did not read?

    Only the part headers are inspected — nothing is decoded, nothing is written. This is the
    one confounder that decides how to read the body-only numbers: a supplier invoice is
    normally a PDF whose text never appears in the body.
    """
    return any(part.get_content_type() == PDF_CT for part in msg.walk())


def addresses(value: str) -> list[str]:
    return [a.lower() for _, a in email.utils.getaddresses([value or ""]) if a]


def correspondents(msg, own: set[str], sent_folder: bool) -> list[tuple[str, str]]:
    """(address, direction) pairs for one message.

    Outbound mail is recognised by its From address, not by its folder: an archived copy of a
    mail we wrote sits in Archive/Sent_Archive and must not become an inbound message from
    Robin to himself. `sent_folder` is the fallback for a mailbox that sends under an alias.
    """
    senders = addresses(msg.get("From", ""))
    from_own = any(a in own for a in senders)
    if from_own or sent_folder:
        to = [a for a in addresses(msg.get("To", "")) + addresses(msg.get("Cc", "")) if a not in own]
        return [(a, "out") for a in to[:1]]
    return [(senders[0], "in")] if senders else []


@dataclass
class IbanSeen:
    iban: str
    first_seen: str
    last_seen: str
    messages: int = 0

    def as_dict(self) -> dict:
        return {"masked": mask_iban(self.iban), "fingerprint": iban_fingerprint(self.iban),
                "first_seen": self.first_seen, "last_seen": self.last_seen,
                "messages": self.messages}


@dataclass
class Corr:
    addr: str
    in_n: int = 0
    out_n: int = 0
    ibans: dict[str, IbanSeen] = field(default_factory=dict)

    @property
    def messages(self) -> int:
        return self.in_n + self.out_n

    def note(self, iban: str, when: str) -> None:
        seen = self.ibans.get(iban)
        if seen is None:
            self.ibans[iban] = IbanSeen(iban, when, when, 1)
            return
        seen.messages += 1
        seen.first_seen = min(seen.first_seen, when)
        seen.last_seen = max(seen.last_seen, when)

    @property
    def distinct_ibans(self) -> int:
        return len(self.ibans)

    def as_dict(self) -> dict:
        return {"addr": self.addr, "messages": self.messages, "in": self.in_n, "out": self.out_n,
                "distinct_ibans": self.distinct_ibans,
                "ibans": [s.as_dict() for s in sorted(self.ibans.values(), key=lambda s: s.first_seen)]}


def summarise(corrs: dict[str, Corr]) -> dict:
    """The numbers that decide the next step. Pure: same input, same counts."""
    with_iban = {a: c for a, c in corrs.items() if c.distinct_ibans}
    ge2 = {a: c for a, c in with_iban.items() if c.messages >= 2}
    single = {a: c for a, c in with_iban.items() if c.messages < 2}
    changed = {a: c for a, c in ge2.items() if c.distinct_ibans >= 2}
    one_iban = {a: c for a, c in ge2.items() if c.distinct_ibans == 1}
    return {
        "correspondents_total": len(corrs),
        "correspondents_with_iban": len(with_iban),
        "corr_ge2_msgs_with_iban": len(ge2),
        "corr_ge2_distinct_ibans": len(changed),
        "corr_ge2_exactly1_iban": len(one_iban),
        "single_msg_corr_with_iban": len(single),
        "single_msg_ibans": sum(c.distinct_ibans for c in single.values()),
        "ibans_distinct": len({i for c in with_iban.values() for i in c.ibans}),
        "ibans_occurrences": sum(s.messages for c in with_iban.values() for s in c.ibans.values()),
    }


def change_examples(corrs: dict[str, Corr], limit: int = 3) -> list[dict]:
    """Correspondents whose IBAN changed, oldest IBAN first, masked. Chronological only."""
    out = []
    for corr in sorted((c for c in corrs.values()
                        if c.messages >= 2 and c.distinct_ibans >= 2),
                       key=lambda c: (-c.distinct_ibans, c.addr)):
        seq = sorted(corr.ibans.values(), key=lambda s: (s.first_seen, s.last_seen))
        if len(seq) < 2:
            continue
        out.append({
            "addr": corr.addr,
            "messages": corr.messages,
            "sequence": [{"masked": mask_iban(s.iban), "fingerprint": iban_fingerprint(s.iban),
                          "first_seen": s.first_seen, "last_seen": s.last_seen,
                          "messages": s.messages} for s in seq],
        })
        if len(out) >= limit:
            break
    return out


def merge(store: dict[str, Corr], addr: str, direction: str, ibans: set[str], when: str) -> None:
    corr = store.setdefault(addr, Corr(addr))
    if direction == "out":
        corr.out_n += 1
    else:
        corr.in_n += 1
    for iban in ibans:
        corr.note(iban, when)


# --------------------------------------------------------------------------- IMAP (read-only)
class Throttle:
    def __init__(self, per_sec: float = MAX_CMDS_PER_SEC):
        self.gap = 1.0 / per_sec
        self.last = 0.0

    def wait(self) -> None:
        delta = time.monotonic() - self.last
        if delta < self.gap:
            time.sleep(self.gap - delta)
        self.last = time.monotonic()


def load_credentials() -> dict[str, str]:
    creds: dict[str, str] = {}
    for line in ENV_PATH.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        creds[key.strip()] = value.strip()
    return creds


def list_folders(conn) -> list[tuple[str, str]]:
    typ, data = conn.list()
    folders = []
    for item in data or []:
        text = item.decode(errors="replace") if isinstance(item, bytes) else str(item)
        m = re.match(r'\((?P<flags>[^)]*)\)\s+"(?P<delim>[^"]*)"\s+(?P<name>.+)$', text)
        if m:
            folders.append((m.group("name").strip('"'), m.group("flags")))
    return folders


def fetch_batch(conn, uids: list[int], throttle: Throttle) -> list[tuple[int, bytes, str]]:
    """(uid, raw_message, internaldate) for each UID. PEEK only — never sets \\Seen.

    One FETCH command per batch of BATCH UIDs. imaplib returns a tuple per message
    (prefix, literal) plus a bare b')' between them, so the UID is read back from the prefix
    rather than assumed from position — a dropped message must not shift every later record.
    """
    if not uids:
        return []
    throttle.wait()
    typ, data = conn.uid("FETCH", ",".join(str(u) for u in uids),
                         "(UID INTERNALDATE BODY.PEEK[])")
    if typ != "OK":
        raise RuntimeError(f"FETCH batch failed: {typ}")
    out: list[tuple[int, bytes, str]] = []
    for item in data or []:
        if not isinstance(item, tuple) or len(item) < 2:
            continue
        prefix = item[0].decode(errors="replace") if isinstance(item[0], bytes) else str(item[0])
        raw = item[1] if isinstance(item[1], bytes) else str(item[1]).encode()
        mu = re.search(r"\bUID (\d+)", prefix)
        md = re.search(r'INTERNALDATE "([^"]+)"', prefix)
        if not mu:
            continue
        out.append((int(mu.group(1)), raw, md.group(1) if md else ""))
    return out


def iso_date(internaldate: str) -> str:
    try:
        return dt.datetime.strptime(internaldate, "%d-%b-%Y %H:%M:%S %z").date().isoformat()
    except Exception:
        return ""


def group_uids(pairs: list[tuple[int, str]], cap: int = 300) -> dict[str, list[int]]:
    """(uid, folder) pairs -> {folder: [uids]}, newest `cap` kept overall.

    UIDs are per folder. Fetching a UID harvested in Sent while Archive is selected returns
    nothing at all and looks exactly like "this correspondent never wrote again", so the folder
    travels with the UID from the SEARCH that produced it until the FETCH that consumes it.
    """
    keep = sorted(set(pairs))[-cap:]
    out: dict[str, list[int]] = {}
    for uid, folder in keep:
        out.setdefault(folder, []).append(uid)
    return {folder: sorted(uids) for folder, uids in out.items()}


def own_addresses(user: str) -> set[str]:
    """Our own addresses. Plus-tags and the bare local part, so a self-addressed alias is ours."""
    local = user.split("@")[0].lower()
    return {user.lower(), local}


def count_window(conn, folder: str, since: str, throttle: Throttle) -> int:
    throttle.wait()
    typ, _ = conn.select(f'"{folder}"', readonly=True)
    if typ != "OK":
        return 0
    throttle.wait()
    typ, data = conn.uid("SEARCH", None, "SINCE", since)
    return len(data[0].split()) if typ == "OK" and data and data[0] else 0


def preflight(name: str, key: str, since_arg: str) -> dict:
    """Folder list plus the window size per folder — read-only, no bodies. The 15k guard runs
    on this, BEFORE a single message is fetched."""
    import imaplib
    import ssl

    conn = imaplib.IMAP4_SSL(HOST, PORT, ssl_context=ssl.create_default_context(), timeout=60)
    conn.login(name if "@" in name else f"{name}@{os.environ.get('DOKIMASIA_IMAP_DOMAIN', 'example.com')}", key)
    throttle = Throttle()
    out = {"mailbox": name, "folders": [], "main_messages": 0, "side_messages": 0}
    try:
        for folder, flags in list_folders(conn):
            kind = classify_folder(folder, flags)
            n = 0 if kind == "skip" else count_window(conn, folder, since_arg, throttle)
            out["folders"].append({"folder": folder, "kind": kind, "count": n})
            out["side_messages" if kind != "main" else "main_messages"] += n
    finally:
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn.logout()
        except Exception:
            pass
    return out


def scan_mailbox(name: str, key: str, since_arg: str, state: dict, dry_run: bool) -> dict:
    import imaplib
    import ssl

    user = name if "@" in name else f"{name}@{os.environ.get('DOKIMASIA_IMAP_DOMAIN', 'example.com')}"
    own = own_addresses(user)
    conn = imaplib.IMAP4_SSL(HOST, PORT, ssl_context=ssl.create_default_context(), timeout=60)
    conn.login(user, key)
    throttle = Throttle()
    started = time.monotonic()
    main: dict[str, Corr] = {}
    side: dict[str, Corr] = {}                 # junk + trash, reported apart, never merged
    counts = {"messages_read": 0, "ibans_occurrences": 0, "messages_with_iban": 0,
              "junk_trash_messages_read": 0, "junk_trash_ibans_occurrences": 0,
              "junk_trash_messages_with_iban": 0, "junk_trash_correspondents_with_iban": 0,
              "messages_with_pdf": 0, "pdf_without_body_iban": 0,
              "folders_scanned": [], "folders_skipped": [], "folder_errors": []}
    try:
        folders = list_folders(conn)
        plan = [(f, fl, classify_folder(f, fl)) for f, fl in folders]
        if dry_run:
            return {"mailbox": name, "dry_run": True, "folders": plan}

        for folder, flags, kind in plan:
            if kind == "skip":
                counts["folders_skipped"].append(folder)
                continue
            try:
                throttle.wait()
                conn.select(f'"{folder}"', readonly=True)
                uidvalidity = int((conn.untagged_responses.get("UIDVALIDITY") or [b"0"])[0])
                throttle.wait()
                typ, data = conn.uid("SEARCH", None, "SINCE", since_arg)
            except Exception as exc:
                counts["folder_errors"].append({"folder": folder, "error": type(exc).__name__})
                continue
            uids = sorted(int(x) for x in (data[0].split() if typ == "OK" and data and data[0] else []))
            st = state.setdefault(name, {}).setdefault(folder, {})
            resumed = False
            if st.get("uidvalidity") == uidvalidity and st.get("since") == since_arg:
                before = len(uids)
                uids = [u for u in uids if u > int(st.get("last_uid", 0))]
                resumed = before != len(uids)
            else:
                st.clear()
                st.update({"uidvalidity": uidvalidity, "since": since_arg, "last_uid": 0})
            counts["folders_scanned"].append({"folder": folder, "kind": kind, "count": len(uids),
                                              "resumed": resumed})
            sent_folder = is_sent_folder(folder, flags)
            for start in range(0, len(uids), BATCH):
                chunk = uids[start:start + BATCH]
                for uid, raw, internaldate in fetch_batch(conn, chunk, throttle):
                    when = iso_date(internaldate) or dt.date.today().isoformat()
                    msg = parse_message(raw)
                    ibans = extract_ibans(body_text(msg, BODY_CHARS))
                    target = main if kind == "main" else side
                    for addr, direction in correspondents(msg, own, sent_folder):
                        merge(target, addr, direction, ibans, when)
                    suffix = "" if kind == "main" else "junk_trash_"
                    counts[f"{suffix}messages_read"] += 1
                    counts[f"{suffix}ibans_occurrences"] += len(ibans)
                    counts[f"{suffix}messages_with_iban"] += 1 if ibans else 0
                    if kind == "main" and has_pdf_attachment(msg):
                        counts["messages_with_pdf"] += 1
                        counts["pdf_without_body_iban"] += 0 if ibans else 1
                    del raw, msg                        # body goes out of scope, never to disk
                st["last_uid"] = max(chunk)
                save_state(state)
        counts["junk_trash_correspondents_with_iban"] = sum(
            1 for c in side.values() if c.distinct_ibans)
    finally:
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn.logout()
        except Exception:
            pass

    summary = summarise(main)
    summary.update(counts)
    summary.update({
        "mailbox": name,
        "runtime_seconds": round(time.monotonic() - started, 1),
        "main_folders": sorted({f["folder"] for f in counts["folders_scanned"] if f["kind"] == "main"}),
        "side_folders": sorted({f["folder"] for f in counts["folders_scanned"] if f["kind"] != "main"}),
        "correspondents": [c.as_dict() for c in sorted(
            (c for c in main.values() if c.distinct_ibans), key=lambda c: (-c.messages, c.addr))],
        "iban_changes": change_examples(main),
        "junk_trash": {"correspondents_with_iban": [
            c.as_dict() for c in sorted(side.values(), key=lambda c: c.addr) if c.distinct_ibans]},
    })
    return summary


def extended_history(name: str, key: str, addrs: list[str], state: dict,
                     cap_per_addr: int = 300, cap_total: int = 3000) -> dict:
    """All-time history of correspondents that ALREADY carried an IBAN in the window.

    Bounded on purpose: only those addresses, at most `cap_per_addr` newest messages each and
    `cap_total` overall. It exists because a six month window can report zero IBAN changes
    simply because the change happened before it — and "how often does an IBAN change" is the
    question the floor depends on. Read-only, PEEK only, same parsing path.
    """
    import imaplib
    import ssl

    user = name if "@" in name else f"{name}@{os.environ.get('DOKIMASIA_IMAP_DOMAIN', 'example.com')}"
    own = own_addresses(user)
    conn = imaplib.IMAP4_SSL(HOST, PORT, ssl_context=ssl.create_default_context(), timeout=60)
    conn.login(user, key)
    throttle = Throttle()
    store: dict[str, Corr] = {}
    read = 0
    matched = 0
    truncated = False
    try:
        folders = [(f, fl) for f, fl in list_folders(conn) if classify_folder(f, fl) == "main"]
        for addr in addrs:
            # UIDs are per FOLDER, not per mailbox: a UID harvested in Sent means a different
            # message (or none) in Archive. Keeping the folder with each UID is not bookkeeping,
            # it is the difference between "no IBAN ever changed" and "the fetch returned nothing
            # because the wrong folder was selected" — the first silent zero this scan hit.
            found: list[tuple[int, str]] = []
            for folder, flags in folders:
                try:
                    conn.select(f'"{folder}"', readonly=True)
                except Exception:
                    continue
                terms = [("FROM", f'"{addr}"')]
                if is_sent_folder(folder, flags):
                    terms.append(("TO", f'"{addr}"'))
                for field_name, value in terms:
                    throttle.wait()
                    typ, data = conn.uid("SEARCH", None, field_name, value)
                    if typ == "OK" and data and data[0]:
                        found.extend((int(x), folder) for x in data[0].split())
            matched += len(found)
            by_folder = group_uids(found, cap_per_addr)
            for folder, folder_uids in by_folder.items():
                if read >= cap_total:
                    truncated = True
                    break
                conn.select(f'"{folder}"', readonly=True)
                for start in range(0, len(folder_uids), BATCH):
                    if read >= cap_total:
                        truncated = True
                        break
                    chunk = sorted(folder_uids)[start:start + BATCH]
                    for uid, raw, internaldate in fetch_batch(conn, chunk, throttle):
                        when = iso_date(internaldate) or dt.date.today().isoformat()
                        msg = parse_message(raw)
                        ibans = extract_ibans(body_text(msg, BODY_CHARS))
                        for who, direction in correspondents(msg, own, False):
                            merge(store, who, direction, ibans, when)
                        read += 1
                        del raw, msg
            if truncated:
                break
    finally:
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn.logout()
        except Exception:
            pass

    changes = []
    for corr in sorted(store.values(), key=lambda c: c.addr):
        if corr.messages < 2 or corr.distinct_ibans < 2:
            continue
        seq = sorted(corr.ibans.values(), key=lambda s: (s.first_seen, s.last_seen))
        changes.append({"addr": corr.addr, "mailbox": name, "messages": corr.messages,
                        "sequence": [{"masked": mask_iban(s.iban), "fingerprint": iban_fingerprint(s.iban),
                                      "first_seen": s.first_seen, "last_seen": s.last_seen,
                                      "messages": s.messages} for s in seq]})
    return {"mailbox": name, "correspondents": len(addrs), "messages_read": read,
            "messages_matched": matched,
            "cap": cap_total, "cap_per_correspondent": cap_per_addr, "truncated": truncated,
            "changes": changes,
            "recurring_single_iban": sum(1 for c in store.values()
                                         if c.messages >= 2 and c.distinct_ibans == 1)}


def save_state(state: dict) -> None:
    if not STATE_PATH:
        return
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(STATE_PATH)


STATE_PATH: pathlib.Path | None = STATE_DEFAULT


def write_outputs(results: dict, json_path: pathlib.Path, md_path: pathlib.Path) -> None:
    json_path.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    md_path.write_text(render_md(results))


def render_md(results: dict) -> str:
    lines = ["# IBAN scan — 6 months, four mailboxes", "",
             f"Window: since **{results['since']}** (generated {results['generated_at']}).",
             f"Validator: `dokimasia.bills.valid_iban` (mod-97), reused unchanged.",
             f"Total runtime: **{results['runtime_seconds']} s** "
             f"(six-month scan {results['main_scan_seconds']} s"
             + (f", all-time pass {round(results['runtime_seconds'] - results['main_scan_seconds'], 1)} s"
                if results.get("extended") else "") + ").", "",
             "Read-only: every SELECT was `readonly=True`, every fetch `BODY.PEEK[]`. No flags, "
             "no moves, no database writes, no bodies on disk.", "",
             "## Per mailbox", "",
             "| mailbox | msgs read | IBANs found | corr ≥1 IBAN | corr ≥2 msgs & ≥2 IBANs | "
             "corr ≥2 msgs & exactly 1 IBAN | single-msg corr (IBANs) | runtime |",
             "|---|---|---|---|---|---|---|---|"]
    for name, r in results["mailboxes"].items():
        lines.append(
            f"| {name} | {r['messages_read']} | {r['ibans_occurrences']} "
            f"({r['ibans_distinct']} distinct) | {r['correspondents_with_iban']} | "
            f"{r['corr_ge2_distinct_ibans']} | {r['corr_ge2_exactly1_iban']} | "
            f"{r['single_msg_corr_with_iban']} ({r['single_msg_ibans']}) | "
            f"{r['runtime_seconds']} s |")
    t = results["totals"]
    lines += ["", "## Totals", "",
              f"- messages read (relationship folders): **{t['messages_read']}**",
              f"- IBAN occurrences: **{t['ibans_occurrences']}**, distinct IBANs: **{t['ibans_distinct']}** "
              f"across all mailboxes ({t['ibans_recurring']} recurring, "
              f"{t['ibans_sole_mention']} mentioned exactly once)",
              f"- correspondents with ≥ 1 IBAN: **{t['correspondents_with_iban']}** of "
              f"{t['correspondents_total']} correspondents",
              f"- of those, ≥ 2 messages: **{t['corr_ge2_msgs_with_iban']}**",
              f"- **≥ 2 different IBANs (the change population): {t['corr_ge2_distinct_ibans']}**",
              f"- ≥ 2 messages and exactly 1 IBAN: **{t['corr_ge2_exactly1_iban']}**",
              f"- excluded by Robin's one-message rule: **{t['single_msg_corr_with_iban']}** "
              f"correspondents carrying **{t['single_msg_ibans']}** IBANs", "",
              "", "### How to read those numbers", ""]
    def pct(a, b):
        return f"{(100.0 * a / b):.1f}%" if b else "—"
    lines += [
        f"- IBAN coverage: {pct(t['correspondents_with_iban'], t['correspondents_total'])} of "
        f"correspondents ({t['correspondents_with_iban']} of {t['correspondents_total']})",
        f"- the one-message rule discards {t['single_msg_corr_with_iban']} of "
        f"{t['correspondents_with_iban']} IBAN correspondents "
        f"({pct(t['single_msg_corr_with_iban'], t['correspondents_with_iban'])})",
        f"- IBANs appearing in only one message: {t['ibans_sole_mention']} of "
        f"{t['ibans_distinct']} distinct — a single mention cannot be anyone's anchor",
        f"- PDF mails with no IBAN in the body: {t['pdf_without_body_iban']} of "
        f"{t['messages_with_pdf']} ({pct(t['pdf_without_body_iban'], t['messages_with_pdf'])}) — "
        "the body-only ceiling",
    ]
    lines += ["", "## Junk and Trash (separate, never relationship evidence)", ""]
    for name, r in results["mailboxes"].items():
        j = r["junk_trash_counts"]
        lines.append(f"- {name}: {j['messages_read']} messages, {j['ibans_occurrences']} IBAN "
                     f"occurrences, {j['correspondents_with_iban']} correspondents with an IBAN")
    lines += ["", "## The attachment confounder", "",
              "Body text only — no attachment was read or written. A supplier invoice is normally a",
              "PDF, so this is the number that says how much of the invoice population the scan",
              "cannot see:", ""]
    for name, r in results["mailboxes"].items():
        if r["messages_with_pdf"]:
            lines.append(f"- {name}: {r['messages_with_pdf']} messages carried a PDF; "
                         f"{r['pdf_without_body_iban']} of those had no IBAN in the body")
    lines += ["",              "An IBAN mentioned in a body is not necessarily the sender's own account: a payment",
              "confirmation quoting a third party lands in the same bucket. Change detection must be",
              "anchored to invoice-shaped mail, not to any IBAN mention.", "",
              "## IBAN changes (masked, first and last four digits only)", ""]
    if results["change_examples"]:
        for ex in results["change_examples"]:
            seq = " → ".join(f"`{s['masked']}` (first {s['first_seen']}, {s['messages']}×)"
                             for s in ex["sequence"])
            lines.append(f"- `{ex['addr']}` — {ex['messages']} messages — {seq}")
    else:
        lines.append("- none found in this window")
    ext = results.get("extended") or {}
    if ext:
        lines += ["", "## Beyond six months, for correspondents that already own an IBAN", "",
                  f"All-time history of the {ext['correspondents']} correspondents that carried an IBAN "
                  f"in the window ({ext['messages_read']} messages, capped at {ext['cap']}). This is "
                  "where an IBAN change would show if the six month window is simply too short.", ""]
        if ext["changes"]:
            for ex in ext["changes"]:
                seq = " → ".join(f"`{s['masked']}` (first {s['first_seen']}, {s['messages']}×)"
                                 for s in ex["sequence"])
                lines.append(f"- `{ex['addr']}` ({ex['mailbox']}) — {ex['messages']} messages — {seq}")
        else:
            lines.append("- no correspondent changed IBAN, even over its full history")
    lines += ["", "## Folders", ""]
    for name, r in results["mailboxes"].items():
        lines.append(f"- {name}: main = {', '.join(r['main_folders']) or '—'}; "
                     f"separate = {', '.join(r['side_folders']) or '—'}; "
                     f"skipped = {', '.join(r['folders_skipped']) or '—'}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    global STATE_PATH
    ap = argparse.ArgumentParser(description="Read-only IBAN scan over six months of mail")
    ap.add_argument("--mailbox", action="append", default=[], choices=MAILBOXES)
    ap.add_argument("--months", type=int, default=6)
    ap.add_argument("--since", default="", help="override: IMAP date, e.g. 16-May-2026")
    ap.add_argument("--state-file", default=str(STATE_DEFAULT))
    ap.add_argument("--no-state", action="store_true", help="do not checkpoint (fresh scan)")
    ap.add_argument("--json", default=str(pathlib.Path.home() / "dokimasia-iban-scan.json"))
    ap.add_argument("--md", default=str(pathlib.Path.home() / "dokimasia-iban-scan.md"))
    ap.add_argument("--dry-run", action="store_true", help="list folders and window sizes only")
    ap.add_argument("--no-extend-history", dest="extend_history", action="store_false",
                    help="skip the bounded all-time pass over IBAN correspondents")
    ap.add_argument("--extend-cap-per-addr", type=int, default=300)
    ap.add_argument("--extend-cap-total", type=int, default=3000)
    args = ap.parse_args(argv)

    STATE_PATH = None if args.no_state else pathlib.Path(args.state_file)
    since = args.since or (dt.date.today() - dt.timedelta(days=30 * args.months)).strftime("%d-%b-%Y")
    since_iso = dt.datetime.strptime(since, "%d-%b-%Y").date().isoformat()
    creds = load_credentials()
    chosen = args.mailbox or list(MAILBOXES)
    state = {}
    if STATE_PATH and STATE_PATH.exists():
        try:
            state = json.loads(STATE_PATH.read_text())
        except Exception:
            state = {}

    results = {"generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
               "since": since_iso, "months": args.months, "host": HOST,
               "validator": "dokimasia.bills.valid_iban", "mailboxes": {}}
    started = time.monotonic()

    pre = {}
    for name in chosen:
        key = creds.get(f"DOKIMASIA_{name.upper()}_KEY")
        if not key:
            print(f"{name}: no DOKIMASIA_{name.upper()}_KEY in {ENV_PATH}", file=sys.stderr)
            continue
        pre[name] = preflight(name, key, since)
        p = pre[name]
        print(f"preflight {name}: {p['main_messages']} main + {p['side_messages']} junk/trash "
              f"= {p['main_messages'] + p['side_messages']} messages since {since_iso}",
              file=sys.stderr)
    if args.dry_run:
        print(json.dumps({"since": since_iso, "preflight": pre}, indent=2))
        return 0
    window = sum(p["main_messages"] + p["side_messages"] for p in pre.values())
    if window > MAX_MESSAGES:
        print(f"ABORT: {window} messages in the window exceeds the {MAX_MESSAGES} guard — "
              f"reporting instead of scanning:\n{json.dumps(pre, indent=2)}", file=sys.stderr)
        return 3
    results["preflight"] = pre

    for name in chosen:
        if name not in pre:
            continue
        key = creds[f"DOKIMASIA_{name.upper()}_KEY"]
        print(f"scanning {name} since {since_iso} …", file=sys.stderr)
        res = scan_mailbox(name, key, since, state, False)
        results["mailboxes"][name] = res
        print(f"  {name}: {res['messages_read']} msgs, {res['ibans_occurrences']} IBANs "
              f"({res['runtime_seconds']} s)", file=sys.stderr)
    results["main_scan_seconds"] = round(time.monotonic() - started, 1)
    total = {"messages_read": 0, "ibans_occurrences": 0, "ibans_distinct": 0,
             "correspondents_total": 0, "correspondents_with_iban": 0,
             "corr_ge2_msgs_with_iban": 0, "corr_ge2_distinct_ibans": 0,
             "corr_ge2_exactly1_iban": 0, "single_msg_corr_with_iban": 0, "single_msg_ibans": 0,
             "messages_with_pdf": 0, "pdf_without_body_iban": 0, "messages_with_iban": 0}
    for res in results["mailboxes"].values():
        for k in total:
            total[k] += int(res.get(k, 0))
    # Distinct IBANs are counted ACROSS mailboxes by fingerprint: the same joint account appears
    # in two separate mailboxes, and summing the per-mailbox counts reported it twice.
    seen_ibans: dict[str, dict] = {}
    for res in results["mailboxes"].values():
        for corr in res["correspondents"]:
            for iban in corr["ibans"]:
                entry = seen_ibans.setdefault(iban["fingerprint"],
                                              {"masked": iban["masked"], "messages": 0})
                entry["messages"] += iban["messages"]
    total["ibans_distinct"] = len(seen_ibans)
    total["ibans_sole_mention"] = sum(1 for v in seen_ibans.values() if v["messages"] == 1)
    total["ibans_recurring"] = len(seen_ibans) - total["ibans_sole_mention"]
    results["distinct_ibans"] = sorted(seen_ibans.values(), key=lambda v: -v["messages"])
    results["totals"] = total
    examples, seen_addrs = [], set()
    for res in results["mailboxes"].values():
        for ex in res["iban_changes"]:
            if ex["addr"] not in seen_addrs:
                examples.append(ex)
                seen_addrs.add(ex["addr"])
    results["change_examples"] = examples[:3]
    for res in results["mailboxes"].values():
        j = {"messages_read": res["junk_trash_messages_read"],
             "ibans_occurrences": res["junk_trash_ibans_occurrences"],
             "messages_with_iban": res["junk_trash_messages_with_iban"],
             "correspondents_with_iban": res["junk_trash_correspondents_with_iban"]}
        res["junk_trash_counts"] = j
        res.pop("junk_trash_messages_read", None)
        res.pop("junk_trash_ibans_occurrences", None)
        res.pop("junk_trash_messages_with_iban", None)
        res.pop("junk_trash_correspondents_with_iban", None)

    if args.extend_history:
        ext = {"correspondents": 0, "messages_read": 0, "cap": 0, "truncated": False, "changes": []}
        for name, res in results["mailboxes"].items():
            addrs = [c["addr"] for c in res["correspondents"]]
            if not addrs:
                continue
            print(f"extended history {name}: {len(addrs)} IBAN correspondents …", file=sys.stderr)
            got = extended_history(name, creds[f"DOKIMASIA_{name.upper()}_KEY"], addrs, state,
                                   cap_per_addr=args.extend_cap_per_addr,
                                   cap_total=args.extend_cap_total)
            ext["correspondents"] += got["correspondents"]
            ext["messages_read"] += got["messages_read"]
            ext["cap"] = max(ext["cap"], got["cap"])
            ext["cap_per_correspondent"] = got["cap_per_correspondent"]
            ext["truncated"] = ext["truncated"] or got["truncated"]
            ext["changes"].extend(got["changes"])
            ext.setdefault("per_mailbox", {})[name] = got
        results["extended"] = ext
    results["runtime_seconds"] = round(time.monotonic() - started, 1)
    write_outputs(results, pathlib.Path(args.json), pathlib.Path(args.md))
    print(f"written: {args.json} {args.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
