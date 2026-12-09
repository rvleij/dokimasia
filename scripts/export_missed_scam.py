#!/usr/bin/env python3
"""Operator-only missed-scam regression fixture exporter (NONRUNTIME, Rank 8).

Exports either a local .eml file or a single read-only IMAP message (EXAMINE +
BODY.PEEK[], strictly refusing Trash/Deleted folders) into a scrubbed, PII-free
regression fixture under tests/fixtures/regressions/.
"""
from __future__ import annotations

import argparse
import email
from email import policy
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dokimasia import config, imap_client, tactic_memory as tm

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = ROOT / "tests" / "fixtures" / "regressions"

FORBIDDEN_FOLDERS = frozenset({
    "trash", "deleted", "deleted items", "deleted messages",
    "prullenbak", "verwijderde items", "bin",
})

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,18}\d)(?!\w)")
URL_RE = re.compile(r"https?://([^\s/<>\"')]+)(/[^\s<>\"')]*)?", re.I)
KEEP_HEADERS = (
    "From", "To", "Reply-To", "Subject", "Date", "Message-ID",
    "In-Reply-To", "References", "Authentication-Results", "X-Spam-Score",
    "X-Spam-Status", "List-Id",
)


def is_forbidden_folder(folder: str) -> bool:
    norm = (folder or "").strip().lower().strip("/")
    leaf = norm.rsplit("/", 1)[-1].rsplit(".", 1)[-1]
    return norm in FORBIDDEN_FOLDERS or leaf in FORBIDDEN_FOLDERS


class _Scrubber:
    def __init__(self) -> None:
        self._emails: dict[str, str] = {}
        self._domains: dict[str, str] = {}
        self._hosts: dict[str, str] = {}

    def _dom(self, dom: str) -> str:
        low = dom.lower()
        if low not in self._domains:
            idx = len(self._domains) + 1
            self._domains[low] = f"domain{idx}.example"
        return self._domains[low]

    def email_addr(self, addr: str) -> str:
        low = addr.lower()
        if low not in self._emails:
            idx = len(self._emails) + 1
            dom = low.rsplit("@", 1)[-1]
            self._emails[low] = f"addr{idx}@{self._dom(dom)}"
        return self._emails[low]

    def host(self, h: str) -> str:
        low = h.lower().split(":", 1)[0]
        if low not in self._hosts:
            idx = len(self._hosts) + 1
            self._hosts[low] = f"link{idx}.example"
        return self._hosts[low]

    def scrub_text(self, text: str) -> str:
        s = text or ""
        s = EMAIL_RE.sub(lambda m: self.email_addr(m.group(0)), s)
        s = URL_RE.sub(lambda m: f"https://{self.host(m.group(1))}/redacted", s)
        s = IBAN_RE.sub("NL00TEST0000000001", s)
        s = PHONE_RE.sub("+31600000000", s)
        return s


def _extract_body_text(msg: email.message.Message) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "").lower()
            if ctype == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    raw = part.get_payload(decode=True) or b""
                    parts.append(raw.decode("utf-8", errors="replace"))
        if parts:
            return "\n".join(parts)
    try:
        content = msg.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    raw = msg.get_payload(decode=True) or b""
    return raw.decode("utf-8", errors="replace")


def export_eml_bytes(raw_bytes: bytes, *, slug: str, expected_min_verdict: str = "suspicious",
                     notes: str = "") -> dict:
    """Convert raw RFC822 bytes into a deterministic, PII-free regression fixture dict."""
    if expected_min_verdict not in ("review", "suspicious", "phishing"):
        raise ValueError(f"invalid expected_min_verdict: {expected_min_verdict}")
    safe_slug = re.sub(r"[^a-z0-9_-]+", "-", (slug or "case").lower()).strip("-") or "case"
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    scrubber = _Scrubber()

    headers: dict[str, str] = {}
    for key in KEEP_HEADERS:
        val = msg.get(key)
        if val is not None:
            headers[key] = scrubber.scrub_text(str(val))[:400]

    body = scrubber.scrub_text(_extract_body_text(msg))[:4000]
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename()
        if fname:
            ext = Path(fname).suffix.lower()[:12]
            attachments.append({"content_type": part.get_content_type(), "ext": ext})

    fixture = {
        "schema": "dokimasia.regression.v1",
        "slug": safe_slug,
        "redacted": True,
        "expected_min_verdict": expected_min_verdict,
        "notes": scrubber.scrub_text(notes)[:300],
        "headers": headers,
        "body": body,
        "attachments": attachments,
    }
    # Final PII safety check: no non-.example email addresses or real IBANs may remain.
    blob = json.dumps(fixture, ensure_ascii=False)
    for m in EMAIL_RE.finditer(blob):
        if not m.group(1).lower().endswith(".example"):
            raise ValueError(f"unredacted email domain remained: {m.group(1)}")
    for m in IBAN_RE.finditer(blob):
        if m.group(0) != "NL00TEST0000000001":
            raise ValueError("unredacted IBAN remained")
    return fixture


def fetch_imap_readonly(mailbox: str, folder: str, uid: int) -> bytes:
    """Read a single message via IMAP EXAMINE + BODY.PEEK[] (never Trash, never sets \\Seen)."""
    if is_forbidden_folder(folder):
        raise ValueError(f"refused forbidden folder (Trash/Deleted invariant R1): {folder}")
    cfg = config.load_config(mailbox)
    client = imap_client.connect(cfg)
    try:
        typ, _ = client.select(folder, readonly=True)
        if typ != "OK":
            raise RuntimeError(f"IMAP EXAMINE failed for {folder}")
        typ, data = client.uid("FETCH", str(int(uid)), "(BODY.PEEK[])")
        if typ != "OK" or not data or not isinstance(data[0], tuple):
            raise RuntimeError(f"IMAP FETCH UID {uid} returned no payload")
        return bytes(data[0][1])
    finally:
        try:
            client.logout()
        except Exception:
            pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export a redacted missed-scam regression fixture.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--eml", type=Path, help="Local .eml file to redact")
    src.add_argument("--mailbox", help="Mailbox for read-only IMAP EXAMINE fetch")
    ap.add_argument("--folder", default="INBOX", help="IMAP folder (never Trash)")
    ap.add_argument("--uid", type=int, help="IMAP UID (required with --mailbox)")
    ap.add_argument("--slug", required=True, help="Output fixture name (e.g. nl-recruiter-2026)")
    ap.add_argument("--expected", default="suspicious", choices=("review", "suspicious", "phishing"))
    ap.add_argument("--notes", default="", help="Short redacted description of the scam tactic")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = ap.parse_args(argv)

    if args.eml:
        raw = args.eml.read_bytes()
    else:
        if not args.uid:
            ap.error("--uid is required with --mailbox")
        raw = fetch_imap_readonly(args.mailbox, args.folder, args.uid)

    fixture = export_eml_bytes(raw, slug=args.slug, expected_min_verdict=args.expected, notes=args.notes)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out = args.out_dir / f"{fixture['slug']}.json"
    out.write_text(json.dumps(fixture, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    print(json.dumps({"status": "exported", "path": str(out), "slug": fixture["slug"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
