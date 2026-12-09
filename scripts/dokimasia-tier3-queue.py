#!/usr/bin/env python3
"""Tier-3 queue check — what the dokimasia daemon wants investigated.

Prints one escalation (or "QUEUE: leeg") plus the path to a read-only copy of the message, and
is injected into the cron job's prompt. Read-only on both sides: the ledger is opened
`mode=ro` because the daemon is its only writer, and the message is fetched with `BODY.PEEK[]`
so nothing is marked seen.

Deliberately dumb: no judgement, no lookups, no model. It answers "is there work" and hands
the investigator exactly the bytes it needs.

The pilot gets only dated `profile_relation_v1` count context; other mailboxes keep
the D2 relation block. Both use one read-only lookup in `dokimasia.baseline`. The
lookup is optional in every direction: no DSN, an unreachable database, an exception or a
2-second overrun all produce exactly one `Baseline: niet beschikbaar (<reden>)` line and the
dossier is otherwise byte-identical to what this script printed before D2. `--no-baseline`
(and `DOKIMASIA_BASELINE=off`) skips the lookup entirely for the same byte-identical output.

The DSN comes from `dokimasia.baseline.resolve_dsn` (env, then configured .env, then PG*
keys in the configured secrets env file) because this script is spawned by cron with only the
IMAP key in its environment.

Reads the PostgreSQL escalation queue through `dokimasia.lane_source.read_queue` —
read-only, floored by the alert watermark (`DOKIMASIA_ALERTS_AFTER`), and gated on
`features.tier3_external_hook` when an explicit `instance.toml` is active.
"""
from __future__ import annotations

import argparse
import email
import imaplib
import json
import logging
import os
import pathlib
import re
import sys
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from dokimasia import instance as _instance  # noqa: E402
from dokimasia.config import load_config  # noqa: E402
from dokimasia.lane_source import alerts_after, ledger_mode, read_queue  # noqa: E402  (PG-only lane source)

CONFIG = os.environ.get("DOKIMASIA_TIER3_CONFIG", "/config/mailboxes/primary.toml")
CONFIGS: dict[str, str] = {}
SCRATCH = pathlib.Path(os.environ.get("DOKIMASIA_SCRATCH_DIR", "/state/scratch"))
MAX_ITEMS = 1

# A dossier is read by a person waiting on a chat; a wedged database must not hold it.
BASELINE_BUDGET_S = 2.0
# `dokimasia.baseline` logs the first absence itself, in this exact shape; its parenthetical
# is the short reason the dossier quotes, so the script never has to guess why it was empty.
_ABSENT = re.compile(r"relatie-baseline niet beschikbaar \(([^)]*)\)")
_OFF = {"off", "0", "false", "no", "nee", "uit"}


def _active_configs() -> dict[str, str]:
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        out = {}
        for label, entry in inst.mailboxes.items():
            out[entry.address] = str(inst.resolve_path(entry.config)) if entry.config else f"/config/{label}-pg.toml"
        if out:
            return out
    return dict(CONFIGS)


def _active_scratch() -> pathlib.Path:
    if _instance.has_explicit_instance():
        return pathlib.Path(_instance.current_instance().instance.state_dir) / "scratch"
    return SCRATCH


def _folders(conn) -> list[str]:
    typ, rows = conn.list()
    names = []
    for row in rows or []:
        text = row.decode(errors="replace")
        names.append(text.split(' "/" ')[-1].strip('"'))
    return names


def _save_message(cfg, message_id: str, uid: int, slug: str) -> str:
    """Fetch the message read-only from wherever it sits now and drop it in scratch."""
    scratch = _active_scratch()
    scratch.mkdir(parents=True, exist_ok=True)
    out = scratch / f"tier3-{slug}.eml"
    box = imaplib.IMAP4_SSL(cfg.imap.host, cfg.imap.port)
    box.login(cfg.imap.mailbox, cfg.imap.password)
    try:
        for folder in _folders(box):
            try:
                if box.select(f'"{folder}"', readonly=True)[0] != "OK":
                    continue
                found = None
                if message_id:
                    typ, data = box.uid("SEARCH", None, "HEADER", "Message-ID", message_id)
                    found = (data[0].split() or [None])[0]
                    if not found:
                        # Keep looking in the remaining folders. Never guess by UID here: the
                        # folders are walked in LIST order, so a UID that does not exist yet in
                        # this folder matches *some other* message, and the investigator then
                        # researches an unrelated mail. Measured 2026-11-14: a stale UID handed it
                        # a 2018 Swedish invoice and it wrote a dossier about the wrong message.
                        continue
                elif uid:
                    found = str(uid).encode()
                if not found:
                    continue
                typ, data = box.uid("FETCH", found, "(BODY.PEEK[])")
                if not data or not isinstance(data[0], tuple):
                    continue
                out.write_bytes(data[0][1])
                return f"{out}  (uit map {folder})"
            except Exception:
                continue
    finally:
        try:
            box.logout()
        except Exception:
            pass
    return ""


def _already_answered(path: str, mailbox: str = '') -> list[dict]:
    """Which escalations the worker has already concluded.

    The daemon marks a row investigated when it ingests `reputation.jsonl`, but that happens on
    the daemon's next wake — so between the dossier and the ingest the row still reads `queued`
    and the next tick would investigate it again. The worker's own answer file is the
    authoritative "already done", so read it here rather than waiting to be told.
    """
    from dokimasia.feedback import valid_feedback
    answered = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.endswith('\n') or not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if valid_feedback(obj, mailbox): answered.append(obj)
    except OSError:
        pass
    return answered


# --- Fase D2: the baseline block ----------------------------------------------

def baseline_enabled(argv=None, env=None) -> bool:
    """True unless `--no-baseline` or DOKIMASIA_BASELINE=off — the escape hatches.

    With the baseline off this script must print exactly what it printed before Fase D2, so
    the flag is read before anything imports or calls `dokimasia.baseline`.
    """
    environ = os.environ if env is None else env
    if str(environ.get("DOKIMASIA_BASELINE", "")).strip().lower() in _OFF:
        return False
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--no-baseline", action="store_true")
    known, _unknown = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    return not known.no_baseline


class _ReasonCapture(logging.Handler):
    """Keep the first absence reason `dokimasia.baseline` logs, and keep it off stderr."""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.reason: str | None = None

    def emit(self, record):
        match = _ABSENT.search(record.getMessage())
        if match and self.reason is None:
            self.reason = match.group(1)


def _unavailable(reason: str) -> list[str]:
    """The one line that replaces the block: never a partial dossier, never a traceback."""
    return [f"Baseline: niet beschikbaar ({reason.strip() or 'onbekend'})"]


def _fmt_day(value) -> str:
    return value.strftime("%Y-%m-%d") if hasattr(value, "strftime") else "?"


def _fmt_month(value) -> str:
    return value.strftime("%Y-%m") if hasattr(value, "strftime") else "?"


def _lines_from_rel(rel: dict) -> list[str]:
    """At most four lines: relation, behaviour, conversation shape, latest mail per direction."""
    lines: list[str] = []
    pct = round((rel.get("reply_rate") or 0.0) * 100)
    latency = rel.get("reply_latency_h")
    median = f"{latency:.1f}u" if latency is not None else "?u"
    lines.append(f"Relatie: {rel.get('kind') or 'onbekend'}, "
                 f"bekend sinds {_fmt_month(rel.get('first_seen'))} — "
                 f"{int(rel.get('in_n') or 0)} in / {int(rel.get('out_n') or 0)} uit, "
                 f"antwoordt {pct}% (mediaan {median})")
    lines.append(f"Gedrag: {int(rel.get('in_junk') or 0)}x junk, "
                 f"{int(rel.get('in_trash') or 0)}x trash, "
                 f"{int(rel.get('initiations') or 0)} gesprekken zelf gestart")
    shapes = ", ".join(f"{shape} ({int(n)})" for shape, n in (rel.get("shapes_top") or []))
    devs = ", ".join(rel.get("dev_kinds") or [])
    lines.append(f"Gespreksvorm: {shapes or 'geen'} — afwijking: {devs or 'geen'}")
    last: list[str] = []
    for label, key in (("in", "last_in"), ("uit", "last_out")):
        item = rel.get(key) or None
        if item:
            last.append(f"{label} {_fmt_day(item.get('at'))} ({item.get('intent') or 'onbekend'})")
    if last:
        lines.append("Laatste mails: " + " / ".join(last))
    return lines


def _baseline_lines(mailbox: str, from_addr: str, from_dom: str, *, message_id: str = '') -> list[str]:
    """The dossier's baseline block, or exactly one `niet beschikbaar` line.

    ONE call to `dokimasia.baseline.lookup` (that module owns the single indexed statement;
    this script must never grow a query of its own), bounded by a hard wall-clock budget
    because a dossier is read by someone waiting. Every failure mode — no DSN, unreachable
    database, missing module, exception, timeout — collapses to the same single line, so the
    rest of the dossier is never degraded and the caller never sees a partial block.
    """
    try:
        from dokimasia.baseline import Baseline, counting_context, counting_line, relation_pilot, resolve_dsn
    except Exception as exc:                           # a missing repo must not break the queue
        return _unavailable(type(exc).__name__)

    pilot = relation_pilot(mailbox)

    def unavailable(reason):
        return [counting_line(counting_context())] if pilot else _unavailable(reason)

    # The lookup logs its own first absence; keep that reason and keep it off stderr.
    capture = _ReasonCapture()
    logger = logging.getLogger("dokimasia.baseline")
    saved = (list(logger.handlers), logger.propagate)
    logger.handlers, logger.propagate = [capture], False
    box: dict = {}

    def work() -> None:
        try:
            # The cron lane is a bare subprocess with only the IMAP key in its environment, so
            # the DSN is resolved from the same files the rest of the deployment uses
            # (dokimasia.baseline.resolve_dsn: env -> configured .env -> PG* secrets).
            dsn = resolve_dsn()
            if not dsn:
                box["nodns"] = True
                return
            bl = Baseline(dsn, with_recent=not pilot)
            try:
                if pilot:
                    box['rel'] = bl.lookup_current(mailbox, from_addr)
                else:
                    from dokimasia.baseline import mid_hash
                    box["rel"] = bl.lookup(mailbox, from_addr, from_dom,
                                           mid=mid_hash(message_id) if message_id else None)
            finally:
                bl.close()
        except BaseException as exc:                   # noqa: BLE001 — nothing may escape
            box["exc"] = exc

    try:
        worker = threading.Thread(target=work, name="baseline-lookup", daemon=True)
        worker.start()
        worker.join(BASELINE_BUDGET_S)
        if worker.is_alive():
            return unavailable(f"timeout na {BASELINE_BUDGET_S:.0f}s")
        if box.get("nodns"):
            return unavailable("geen DSN geconfigureerd")
        if "exc" in box:
            # The exception TYPE only: psycopg2 echoes a malformed DSN (with its password)
            # inside the error text, and a dossier ends up in a chat.
            return unavailable(type(box["exc"]).__name__)
        rel = box.get("rel")
        if not rel:
            return unavailable(capture.reason or "geen relatie bekend")
        return [counting_line(rel['counts'])] if pilot else _lines_from_rel(rel)
    except Exception as exc:                           # the helper's own failure, never the cron's
        return unavailable(type(exc).__name__)
    finally:
        logger.handlers, logger.propagate = saved


def _dossier_lines(cfg, row, *, with_baseline: bool = True) -> list[str]:
    """The whole dossier for one escalation row, one line per element.

    `with_baseline=False` is the pre-D2 text byte for byte — the two callers of this
    function exist precisely so that equality is testable rather than asserted.
    """
    row = dict(row)
    mailbox = row.get('mailbox')
    configs = _active_configs()
    if mailbox not in configs or mailbox != cfg.imap.mailbox:
        raise ValueError('unknown or mismatched dossier mailbox')
    for key in ('campaign', 'from_domain', 'subject', 'category', 'model_verdict',
                'model_reasons', 'campaign_label'):
        if row.get(key) is None: row[key] = 'onbekend'
    row['trigger_reasons'] = row.get('trigger_reasons') or 'onbekend'
    confidence = f"{row['confidence']:.2f}" if row.get('confidence') is not None else 'onbekend'
    lines = [
        f"QUEUE: 1 escalatie (id {row['id']}, campagne {row['campaign']})",
        f"  afzender  : {row['from_addr']}  (domein {row['from_domain']})",
        f"  onderwerp : {row['subject']}",
        f"  categorie : {row['category']}",
        f"  model     : {row['model_verdict']} {confidence}"
        f" — {row['model_reasons'].replace(chr(10), ' | ')}",
        f"  trigger   : {row['trigger_reasons'].replace(chr(10), ' | ')}",
        f"  patroon   : {row['campaign_label']}",
    ]
    if row.get('decision_evidence') not in (None, '', '{}', {}):
        lines.append('  actueel besluitbewijs: ' + str(row['decision_evidence']))
        try:
            evidence = row['decision_evidence']
            if isinstance(evidence, str):
                evidence = json.loads(evidence)
            shared = evidence.get('campaign_metadata', {})
            ref = shared.get('shared_dossier_ref', '')
            if re.fullmatch(r'campaign-[0-9a-f]{32}', ref):
                lines.append(f'  gedeelde metadata-dossierreferentie: {ref}')
                lines.append('  coördinatie: hergebruik alleen metadata-onderzoek onder deze referentie; '
                             'dit incident, Message-ID, conclusie en feedback blijven mailbox-specifiek; '
                             'geen inhoud of incident-ID van andere mailboxen overnemen.')
        except (ValueError, TypeError, AttributeError):
            pass
    if with_baseline:
        lines += [f"  {line}" for line in
                  _baseline_lines(cfg.imap.mailbox, row["from_addr"], row["from_domain"],
                                  message_id=row.get('message_id') or '')]
    slug = f"{row['campaign']}-{row['id']}"
    path = _save_message(cfg, row["message_id"] or "", row["uid"] or 0, slug)
    lines.append(f"  bericht   : {path or 'NIET GEVONDEN'}")
    lines.append(f"  message-id: {row['message_id']}")
    return lines


def _card_lines(row) -> list[str]:
    """Mint once from the actual queue row, never from model output or chat text."""
    from dokimasia import lane_source, tier3_cards
    if ledger_mode() != 'pg':
        raise ValueError('tier-3-kaarten vereisen Postgres; geen SQLite-terugval')
    conn = lane_source.open_feedback_ledger(readonly=False)
    try:
        question = tier3_cards.mint_question(conn, mailbox=row['mailbox'], case=row['id'])
    finally:
        conn.close()
    return [f"KAART — letterlijk als enige slotlink overnemen voor zaak {row['id']}:",
            f"Bekijk onderzoek en geef je antwoord (zaak {row['id']}):",
            question['url']]


def main() -> int:
    # Portal investigations are local input, not a chat prompt. The runner
    # publishes only the validated result using dokimasia.research_ready.
    local_input = '--local-input' in sys.argv[1:]
    report = '--report' in sys.argv[1:]
    if report and not local_input:
        print('QUEUE: --report vereist --local-input', file=sys.stderr)
        return 2
    if _instance.has_explicit_instance() and not _instance.current_instance().features.tier3_external_hook:
        print('QUEUE: uitgeschakeld (features.tier3_external_hook = false)')
        return 0
    mode = ledger_mode()
    if mode != 'pg':
        raise ValueError('tier-3 queue requires Postgres; SQLite support has been removed')
    from contextlib import closing
    if not local_input:
        print('QUEUE: gebruik --local-input voor de beslisinbox', file=sys.stderr)
        return 2
    from dokimasia import decision_notices, lane_source
    with closing(lane_source.open_feedback_ledger(readonly=True)) as conn:
        floor = decision_notices.historical_floor(conn)
    return _run_queue(mode, local_input, floor, report=report)


def _run_queue(mode, local_input, cutover_at=None, *, report=False):
    if mode != 'pg':
        raise ValueError('tier-3 queue requires Postgres; SQLite support has been removed')
    with_baseline = baseline_enabled()
    # Read-only Postgres read through lane_source (this script owns no connection),
    # floored by the alert watermark: pre-watermark escalations never become dossiers.
    raw = read_queue(max(alerts_after(), cutover_at.timestamp()), for_portal=True) if local_input else read_queue(alerts_after())
    from dokimasia.feedback import matches_incident
    configs = _active_configs()
    rows = []
    for raw_row in raw:
        row = dict(raw_row)
        mailbox = row.get('mailbox')
        if mailbox not in configs:
            raise ValueError('unknown queue mailbox')
        if not local_input and _instance.portal_only_for_mailbox(mailbox):
            continue  # legacy prompt goes to a single operator destination
        cfg = load_config(configs[mailbox])
        if cfg.imap.mailbox != mailbox:
            raise ValueError('queue config mailbox mismatch')
        answered = [] if local_input else _already_answered(cfg.escalation.reputation_path, mailbox)
        # Only an explicit escalation-id can suppress a queue row before ingest.
        # Message-ID-only results may be ambiguous (automatic + human incidents);
        # the daemon resolves those atomically and must remain the authority.
        if not any(obj.get('escalation_id') and matches_incident(obj, row) for obj in answered):
            rows.append((cfg, row))
        if len(rows) >= MAX_ITEMS:
            break
    if not rows:
        print("QUEUE: leeg")
        return 0
    for cfg, row in rows:
        if report:
            baseline = _baseline_lines(row['mailbox'], row['from_addr'], row['from_domain'] or '',
                                       message_id=row['message_id'] or '') if with_baseline else []
            print(json.dumps(dict(mailbox=row['mailbox'], case=row['id'], version=row['research_version'],
                                  report=_report(row, baseline))))
            return 0
        print("\n".join(_dossier_lines(cfg, row, with_baseline=with_baseline)))
        if local_input:
            print(f"  publicatieversie: {row['research_version']}")
            continue
        print("\n".join(_card_lines(row)))
    return 0


def _report(row, baseline):
    """Local second pass over recorded evidence; no side effects or human verdict."""
    evidence = row.get('decision_evidence') or {}
    if isinstance(evidence, str):
        evidence = json.loads(evidence)
    if not isinstance(evidence, dict) or evidence.get('version') != 1:
        evidence = {}
        summary = 'Onvoldoende besluitbewijs'
    elif (evidence.get('payment') or {}).get('changed') is True:
        summary = 'Betaalgegevens wijken af'
    elif evidence.get('hard') is True:
        summary = 'Verdacht'
    else:
        summary = 'Legitimiteit niet bevestigd'

    def clean(value):
        return ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())[:850]

    findings = [f"Aanleiding: {clean(row.get('trigger_reasons') or 'handmatig aangevraagd')}"]
    findings.extend(f'Vastgelegd signaal: {clean(hit)}' for hit in evidence.get('hits', [])[:6] if clean(hit))
    findings.extend(clean(line) for line in baseline[:4] if clean(line))
    findings.append('Lokale toets van opgeslagen besluitbewijs en relatiehistorie. Geen externe verificatie of '
                    'hercontrole van bijlagen. Controleer order, betaling of zending via een bekend kanaal.')
    return dict(summary=summary, findings=findings)


if __name__ == "__main__":
    raise SystemExit(main())
