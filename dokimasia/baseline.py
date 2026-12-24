"""Fase D1: the read-only relation-baseline lookup — ONE indexed SQL statement per mail.

What "known" is allowed to mean (the floor rule, non-negotiable):

* the baseline may only RAISE a floor, never lower one. Relation facts (in_n, out_n,
  reply_rate, age, kind) enter `signals.rule_signals` as *observations*; only deviations
  (`dev`) raise, and no code path from baseline data ever calls `mark_hard()`. Hard
  signals (lookalike domain, punycode, link-text mismatch, dmarc=fail, claimed-own-address)
  are untouched by anything this module returns, however well known the sender is.
* junk and trash never count (the `rel_effective` view), so a junked sender stays a
  stranger here even when the folder holds forty of its mails.
* everything is PER MAILBOX: `contact` is keyed (mailbox, addr), so a relation borrowed
  from another mailbox's post is impossible by construction.

Failure contract (the reason this module exists in this shape): no DSN, a connection
error or an empty result all return ``None`` and log ONCE — a baseline that is down must
behave exactly like a baseline that was never configured, and must never raise into the
daemon loop. The connection is opened read-only, so this module cannot write even if a
query is wrong.

The lookup is a single statement with CTEs over `rel_effective`, `contact`, `shape_seen`,
`rel_dev` and (only when the mail's own vector exists) `shape_vec`, fully qualified and
parameterised. `mid` is the sha256(Message-ID)[:32] the harvest stores: given, the
deviations are filtered to those recorded for THIS message (the replay case); absent, the
sender-level kinds are returned. `shape`/`intent` are the live mail's rule-decided
signature: when they differ from the sender's memory the lookup itself derives the
`nieuwe_vorm` / `intentie_verschuiving` deviations for this mail — the deviations a NEW
mail can have, because nothing has written it into the baseline yet.
"""
from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg2
import psycopg2.extras

log = logging.getLogger("dokimasia.baseline")

RELATION_PILOT = ''
RELATION_VERSION = 'profile_relation_v1'


def relation_pilot(mailbox):
    from . import instance as _instance
    addr = (mailbox or '').strip().lower()
    if _instance.has_explicit_instance():
        return addr in _instance.current_instance().relation_v2_mailboxes
    return bool(RELATION_PILOT) and addr == RELATION_PILOT


def counting_context(row: dict | None = None, *, now: datetime | None = None) -> dict:
    """Project known counts only with an anchored, fresh mailbox watermark."""
    row = row or {}
    now = now if now is not None else row.get('observed_at')
    as_of = row.get('as_of')
    last_cursor = row.get('last_cursor', as_of)
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        as_of = None
    fresh = (as_of is not None and isinstance(now, datetime) and now.utcoffset() is not None
             and isinstance(last_cursor, datetime) and last_cursor.utcoffset() is not None
             and as_of <= last_cursor <= now and now - as_of <= timedelta(hours=2))
    result = dict(version=RELATION_VERSION, source='baseline_harvest/cursor',
                  as_of=as_of.astimezone(timezone.utc).isoformat() if as_of is not None else None,
                  status='telling_verouderd')
    if fresh:
        if row.get('in_n') is None:  # a completed scan is not a contact row
            result['status'] = 'geen_telling'
        else:
            last_seen = row.get('last_seen')
            result.update(status='actueel', in_n=row['in_n'], out_n=row['out_n'],
                          last_seen=last_seen.astimezone(timezone.utc).isoformat() if last_seen else None)
    return result


def counting_line(context):
    """One factual line for current surfaces, also readable from a frozen snapshot."""
    date = f"; peildatum {context['as_of']}" if context.get('as_of') else ''
    status = context.get('status')
    if status == 'actueel' and all(type(context.get(k)) is int for k in ('in_n', 'out_n')):
        detail = (f"{context['in_n']} ontvangen / {context['out_n']} uitgaand (inclusief concepten)"
                  + (f"; laatst gezien {context['last_seen']}" if context.get('last_seen') else ''))
    else:
        detail = ('geen_telling' if status == 'geen_telling' else 'telling_verouderd') + ' — geen actuele telling'
    return f"Baselinetelling (context): {detail}{date}; bron: headeroogst"


def extract_v2_claims(scope: dict | None, claims: dict | None, now: datetime | None) -> dict:
    """Filter relation_snapshot_v2 claims to fresh, switch-enabled, actueel facts only."""
    if not scope or not scope.get('collect') or not isinstance(claims, dict) or not isinstance(now, datetime):
        return {}
    if now.utcoffset() is None:
        return {}
    fresh_limit = timedelta(hours=2)

    def _fresh_val(name: str, switch: str):
        if not scope.get(switch):
            return None
        item = claims.get(name)
        if not isinstance(item, dict) or item.get('status') != 'actueel' or 'value' not in item:
            return None
        as_of_raw = item.get('as_of')
        if not isinstance(as_of_raw, str):
            return None
        try:
            as_of = datetime.fromisoformat(as_of_raw)
        except ValueError:
            return None
        if as_of.utcoffset() is None or as_of > now or (now - as_of) > fresh_limit:
            return None
        return item.get('value')

    out: dict[str, Any] = {}
    shapes = _fresh_val('shapes_top', 'shapes')
    if isinstance(shapes, list):
        top = [(str(x['vorm']), int(x['aantal'])) for x in shapes[:2]
               if isinstance(x, dict) and x.get('vorm') and isinstance(x.get('aantal'), int)]
        if top:
            out['shapes_top'] = top
    rr = _fresh_val('reply_rate', 'replies')
    if isinstance(rr, dict) and 'percentage' in rr and 'basis' in rr:
        out['reply_rate'] = rr
    lat = _fresh_val('reply_latency_h', 'replies')
    if isinstance(lat, dict) and 'uren' in lat:
        out['reply_latency_h'] = lat
    init = _fresh_val('initiations', 'starts')
    if isinstance(init, dict) and 'aantal' in init and 'basis' in init:
        out['initiations'] = init
    return out


def _relation_v2_sql(schema):
    return f"""
    SELECT s.collect, s.shapes, s.replies, s.starts,
           snap.claims, statement_timestamp() AS observed_at
      FROM {schema}.relation_scope_v2 s
      LEFT JOIN LATERAL (
          SELECT claims FROM {schema}.relation_snapshot_v2
          WHERE mailbox = s.mailbox AND addr = %s
          ORDER BY revision DESC LIMIT 1
      ) snap ON true
     WHERE s.mailbox = %s AND s.collect
    """


def _relation_sql(schema):
    # INBOX plus the known Sent/Draft lanes anchor freshness, not coverage. Historical
    # archive/custom folder cursors can outlive those folders and do not anchor the clock.
    # Use the oldest anchor: a fresh Draft scan must not mask a stalled INBOX (or Sent).
    # The prefix classes follow the hourly updater; passive paths never qualify.
    return f"""
    WITH watermark AS (
        SELECT CASE WHEN bool_or(upper(folder) = 'INBOX') AND bool_and(uidvalidity > 0)
                    THEN min(updated_at) END AS as_of,
               max(updated_at) AS last_cursor
        FROM {schema}.cursor WHERE mailbox = %s
          AND (upper(folder) = 'INBOX' OR replace(folder, chr(92), '/') ~* '(^|/)[[:space:]]*(sent|verzonden|draft|concepten)')
          AND replace(folder, chr(92), '/') !~* '(^|/)[[:space:]]*(junk|spam|trash|deleted)'
    )
    SELECT w.*, statement_timestamp() AS observed_at,
           c.in_n, c.out_n, c.in_junk, c.first_seen, c.last_seen, c.kind, c.kind_source, c.approved_by
      FROM watermark w LEFT JOIN {schema}.contact c ON c.mailbox = %s AND c.addr = %s
    """


# Shared relay, freemail, ESP, accounting and SaaS-mailer domains where different tenants share
# Shared-domain constants and predicates live in pure-stdlib `features.py` so `instance.py`
# and `init_cli.py` can check shared consumer mailbox domains without importing `psycopg2`.
from .features import (
    SHARED_MAILBOX_DOMAINS,
    SHARED_SENDER_DOMAINS,
    is_shared_mailbox_domain,
    is_shared_sender_domain,
)


def eligible_domain_relation(domain_relation: dict | None, *, auth: dict | None,
                             from_dom: str) -> dict | None:
    """Gate domain-level relation context on strict DMARC=pass, non-shared domain, and 0x junk."""
    if not isinstance(domain_relation, dict):
        return None
    if (auth or {}).get("dmarc") != "pass":
        return None
    dom = (domain_relation.get("dom") or from_dom or "").strip().lower()
    if not dom or is_shared_mailbox_domain(from_dom) or is_shared_mailbox_domain(dom):
        return None
    if int(domain_relation.get("in_junk") or 0) != 0:
        return None
    if int(domain_relation.get("in_n") or 0) <= 0 and int(domain_relation.get("out_n") or 0) <= 0:
        return None
    return domain_relation


def _domain_relation_sql(schema: str) -> str:
    return f"""
    SELECT count(*)::int AS addr_count,
           coalesce(sum(e.in_n), 0)::int AS in_n,
           coalesce(sum(e.out_n), 0)::int AS out_n,
           coalesce(sum(c.in_junk), 0)::int AS in_junk,
           min(c.first_seen)::date AS first_seen,
           max(c.last_seen)::date AS last_seen
      FROM {schema}.contact c
      JOIN {schema}.rel_effective e ON e.mailbox = c.mailbox AND e.addr = c.addr
     WHERE c.mailbox = %s AND lower(c.dom) = %s
    """


def _sender_history_sql(schema: str) -> str:
    return f"""
    WITH judged AS (
        SELECT verdict, category, first_seen,
               CASE WHEN pg_input_is_valid(decision_evidence, 'jsonb')
                    THEN decision_evidence::jsonb END AS ev
          FROM {schema}.mail
         WHERE mailbox = %s AND lower(from_addr) = %s AND status = 'classified'
    ), clean_safe AS (
        SELECT category, first_seen, ev
          FROM judged
         WHERE verdict = 'safe'
           AND COALESCE(CASE WHEN (ev->>'effective_level') ~ '^[0-9]+$'
                             THEN (ev->>'effective_level')::int END, 0) = 0
    )
    SELECT count(*)::int AS safe_n,
           count(*) FILTER (WHERE category = 'bill')::int AS safe_bills_n,
           min(to_timestamp(first_seen))::date AS first_seen,
           count(*) FILTER (
               WHERE (ev #>> '{{display_risk,spam_score}}') ~ '^-?[0-9]+(\\.[0-9]+)?$'
           )::int AS rspamd_n,
           percentile_cont(0.5) WITHIN GROUP (
               ORDER BY (ev #>> '{{display_risk,spam_score}}')::double precision
           ) FILTER (
               WHERE (ev #>> '{{display_risk,spam_score}}') ~ '^-?[0-9]+(\\.[0-9]+)?$'
           ) AS rspamd_median
      FROM clean_safe
    """

# The escalation reference's measurement of "a stranger": no mail in either direction,
# per THIS mailbox. Junk/trash copies sit in in_junk/in_trash and never enter in_n/out_n.
DORMANT_DAYS = 180.0

# The deviation kinds that describe THIS mail against the sender's measured memory.
# `eerste_contact` and `slapend` are historical sender facts, never per-mail raises:
# a new mail has no rel_dev row of its own, so those kinds can only ever come back on
# a replay of an already-harvested message (or, leak-shaped, from the sender-level
# union a Message-ID-less mail would see). Their live equivalents — the first-contact
# rule and the escalation dormant branch — both carry the personalisation guard a bare
# raise would bypass.
RAISING_DEVS = ("nieuwe_vorm", "intentie_verschuiving", "antwoordpatroon_gebroken")

# A card click is not a labeler kind. `geblokkeerd` is deliberately absent from
# taxonomy.CONTACT_KINDS: the labeler must never assign it, and kind_source='human'
# stops the labeler overwriting it. The schema has no CHECK on contact.kind.
HUMAN_TRUST_KIND = "vertrouwd"
HUMAN_BLOCK_KIND = "geblokkeerd"


def human_trusted(kind, kind_source) -> bool:
    """THE one owner of who is trusted.

    A human pressing Vertrouwd writes ``kind='vertrouwd'`` and
    ``kind_source='human'`` (and ``approved_by='card'`` / ``approved_at``).
    That pair is the only thing that may lower an automatic deviation floor —
    shape, intent, reply-rhythm, and the own-domain floor that is raised only
    from ``raising_devs``. It satisfies the thin-relation gate: the recorded
    override is the establishment, not ``in_n + out_n``.

    It never touches a hard signal (those do not come through here) and never
    the model's own verdict (``policy.decide`` still takes ``max(model, floor)``).
    ``signals`` and ``escalation`` pass ``kind`` / ``kind_source`` in; nothing
    else decides.
    """
    return (kind or "") == HUMAN_TRUST_KIND and (kind_source or "") == "human"


def human_blocked(kind, kind_source) -> bool:
    """A human pressing Junk wrote ``kind='geblokkeerd'``, ``kind_source='human'``.

    Future mail floors to ``suspicious`` and earns an alert that names the
    sender so the block can be undone. Not automatic junk, never a hard bit,
    never rspamd training — ``policy.decide`` only routes to Junk when the
    level is phishing AND ``hard`` is set, and this fact sets neither.
    """
    return (kind or "") == HUMAN_BLOCK_KIND and (kind_source or "") == "human"


def blocked_notice(addr: str) -> str:
    """The alert line for a blocked sender. Names the address and the undo."""
    who = (addr or "").strip() or "deze afzender"
    return (
        f"afzender {who} geblokkeerd (kaart) — vloer suspicious, "
        "niet automatisch junk, geen rspamd-training. "
        "Ongedaan: zet contact.kind terug (approved_by=card)."
    )


def thin_relation_open(relation, *, kind=None, kind_source=None) -> bool:
    """True when the thin-relation gate would suppress a deviation raise.

    A human Vertrouwd satisfies the gate (returns False): the override is
    recorded, so the count is not what decides. Satisfying the gate is not a
    raise — ``human_trusted`` still silences the deviation floor.
    """
    k = kind if kind is not None else (None if relation is None else relation.get("kind"))
    ks = (kind_source if kind_source is not None
          else (None if relation is None else relation.get("kind_source")))
    if human_trusted(k, ks):
        return False
    if relation is None:
        return False
    return int(relation.get("in_n") or 0) + int(relation.get("out_n") or 0) < 2


def exact_own_domain(from_addr: str, own_domain: str) -> bool:
    """From is exactly ``@own_domain``. A subdomain does not inherit.

    ``jane@mail.example.com`` ends in ``example.com`` but not in ``@example.com`` — the
    review measured that on purpose, and this is the same test the old callers
    each wrote out by hand. Shared/freemail mailbox domains never match.
    """
    own = (own_domain or "").strip().lower()
    if not own or is_shared_mailbox_domain(own):
        return False
    addr = (from_addr or "").strip().lower()
    return addr.endswith("@" + own)


def own_domain_status(from_addr: str, own_domain: str,
                      auth: dict | None = None) -> str:
    """THE own-domain exemption. One function; ``signals`` and ``escalation`` both
    call it and nothing else decides.

    Returns:

    * ``'authenticated'`` — From is exactly our domain AND the mail is genuinely us:
      ``dmarc=pass`` (a pass from our authserv is alignment), ``local_mta_injected``
      (our MTA, no external hop), or ``local_submission`` (``smtp.auth`` of our
      domain — provenance an attacker cannot type into our Authentication-Results).
      Escalation closes the dossier. The floor is not an exemption: a raising dev
      still moves it to ``review`` (Robin, 2026-11-16 — a question, not a dossier).
    * ``'claim'`` — the same From, and nothing proves it. An external hop claiming
      our address is this. Not exempt at all: the floor moves, and escalation does
      not return early.
    * ``''`` — not our domain. ``jane@mail.example.com`` and ``attacker@example.com.evil.tld``
      are this, on purpose.
    """
    if not exact_own_domain(from_addr, own_domain):
        return ""
    auth = auth or {}
    if (auth.get("dmarc") == "pass"
            or auth.get("local_mta_injected")
            or auth.get("local_submission")):
        return "authenticated"
    return "claim"


# One flag per conversation per day. A compromised mailbox that keeps replying
# must not paint twenty yellow flags; the next mail after the window still floors.
OWN_DOMAIN_FLOOR_WINDOW_S = 86400.0


def own_domain_thread_keys(msg, from_addr: str) -> tuple[str, ...]:
    """Keys for the 24h own-domain floor dedupe.

    A reply carries References/In-Reply-To; those Message-IDs are keys, plus this
    mail's own Message-ID (so the next reply finds this one), plus the
    subject+sender fallback ``thread_level`` already uses. Stored next to the
    ledger's other dedupe (``mail`` / ``reputation``), not in it — the judged-mail
    row stores the model's verdict, not this floor.
    """
    import hashlib

    from .features import subject_key, thread_refs

    keys: list[str] = []
    mid = str(msg.get("Message-ID") or "").strip()
    if mid:
        keys.append("mid:" + mid)
    for ref in thread_refs(msg):
        token = "mid:" + ref
        if token not in keys:
            keys.append(token)
    subj = subject_key(str(msg.get("Subject") or ""))
    addr = (from_addr or "").strip().lower()
    if subj and addr:
        blob = f"{subj}\x1f{addr}".encode("utf-8", "surrogateescape")
        keys.append("subj:" + hashlib.sha256(blob).hexdigest()[:32])
    return tuple(keys)


def raising_devs(dev, relation: dict | None = None, *,
                 kind=None, kind_source=None) -> tuple[str, ...]:
    """THE one owner of which deviation kinds may raise the floor to ``review``
    and open the escalation dev gate for THIS mail.

    Both consumers — ``signals.rule_signals`` (the floor) and
    ``escalation.should_escalate`` (the dossier gate) — call this function for
    the kind list and nothing else. They pass the correspondent's ``kind`` and
    ``kind_source``; who is trusted is ``human_trusted``, not a second check.
    The own-domain exemption is NOT here: it lives in ``own_domain_status``,
    and since 2026-11-16 it no longer swallows the raise (a raising dev on our
    own domain floors to ``review`` either way; only an authenticated sender
    skips the dossier). A human Vertrouwd does silence that floor, because the
    floor is raised only from the tuple this function returns.

    Measured on the 448-row replay of 2026-11-15 (29 raised, 0 lowered):

    1. Only RAISING_DEVS count. ``eerste_contact`` and ``slapend`` (and any
       unknown kind) are observations: 12 of the 29 raises rested on them and
       not one earned a dossier.
    2. A relation of a single mail is not established (1 of the 29 — the ONVZ
       sibling case): with in_n + out_n < 2 there is no pattern to deviate from
       yet, because the one mail IS the baseline. The sender stays reachable
       through the model and through every mail-own rule; only the deviation
       backstop waits for a second measured mail. A human Vertrouwd satisfies
       this gate (``thin_relation_open`` is False) and then silences the raise:
       the override is the establishment, and it is the only lowering.

    The floor a caller derives from this is capped at ``review``; no path from
    here ever reaches ``hard`` or Junk. Observations for every dev kind still
    render in ``signals['hits']`` — the policy decides consequences, never
    visibility. The model's own verdict is not an input here.
    """
    k = kind if kind is not None else (None if relation is None else relation.get("kind"))
    ks = (kind_source if kind_source is not None
          else (None if relation is None else relation.get("kind_source")))
    kinds = tuple(name for name in (dev or ()) if name in RAISING_DEVS)
    if not kinds:
        return ()
    # The only lowering: a recorded human override. Hard signals never arrive
    # as `dev`, so they cannot be softened by this return.
    if human_trusted(k, ks):
        return ()
    if thin_relation_open(relation, kind=k, kind_source=ks):
        return ()
    return kinds

# Identical to scripts/baseline_harvest.py (the single source of truth for the STORED
# format; this copy exists so the daemon package does not import from scripts/). Pinned
# equal by test_baseline.TestHarvestParity.
_REPLY_PREFIX = re.compile(r"^\s*(?:(?:re|fw|fwd|aw|antw|sv)\s*(?:\[\d+\])?\s*:\s*)+", re.I)
_TOKEN = re.compile(r"[^\W\d_]+", re.UNICODE)     # letters incl. Cyrillic; no digits, no `_`


def mid_hash(message_id: str) -> str:
    """sha256(Message-ID)[:32] — the `mid` the harvest keys `msg` and `rel_dev.detail` on."""
    import hashlib
    return hashlib.sha256(str(message_id).encode("utf-8", "surrogateescape")).hexdigest()[:32]


def normalise_subject_key(subject) -> str:
    """The harvest's subject_key: lowercase, reply prefixes stripped, letters only, ≤6 tokens.

    Deliberately NOT features.subject_key (that one keeps punctuation and digits): the
    baseline's stored subj_key is this format, and rule_intent was calibrated on it.
    """
    return " ".join(_TOKEN.findall(_REPLY_PREFIX.sub("", str(subject or "")).lower())[:6])


def live_shape(msg, from_addr: str, from_dom: str) -> tuple[str | None, str | None]:
    """(shape, intent) for an incoming mail, or (None, None) when no rule decides.

    The live shape must be comparable with the baseline's memory, and that memory was
    labelled rules-first (Fase C1) with the model filling the leftovers — so a live shape
    exists ONLY when `taxonomy.rule_intent` decides. A '-'-shaped live mail can never be
    compared against memory: comparing anyway would fire nieuwe_vorm on every mail the
    rules cannot name. No shape -> no live deviation check, which is the conservative
    side of the floor rule ("when in doubt, keep the old behaviour").

    The header predicates are the harvest's own, letter for letter, because shape
    equality with the stored shapes is the whole point: has_attach from the raw
    Content-Type ("multipart/mixed" substring, not the parsed MIME tree), is_list from
    List-Id, is_reply from In-Reply-To.
    """
    from .taxonomy import rule_intent, shape as shape_signature
    ctx = dict(subj_key=normalise_subject_key(msg.get("Subject", "")),
               from_local=(from_addr or "").split("@")[0].strip().lower(),
               from_dom=(from_dom or "").strip().lower(),
               is_list=bool(msg.get("List-Id")),
               has_attach="multipart/mixed" in (msg.get("Content-Type") or "").lower(),
               direction="i",                                   # the daemon judges INBOX mail
               is_reply=bool((msg.get("In-Reply-To") or "").strip()))
    hit = rule_intent(ctx)
    if not hit:
        return None, None
    intent, _rule_name = hit
    return (shape_signature(intent, bool(ctx["has_attach"]), bool(ctx["is_list"]),
                            bool(ctx["is_reply"])),
            intent)


def _lookup_sql(schema: str, *, with_recent: bool = False) -> str:
    """One statement. `%s` placeholders in call order; every table fully qualified.

    `with_recent` adds the two message-level CTEs the tier-3 dossier needs (newest mail
    per direction). They are OPT-IN because they cost two `msg_copy` scans and take the
    media-reported 1.10 ms lookup to ~8 ms — a price the daemon's per-mail path has no
    reason to pay, while the dossier (once per escalation) does.
    """
    s = schema
    recent_ctes = ""
    recent_select = ""
    recent_join = ""
    if with_recent:
        # The newest GENUINE inbound copy (junk and trash never count — the rel_effective
        # bucket) and the newest outbound copy that names this address as a recipient.
        # A NULL date means "no mail that way"; the dossier omits the direction rather
        # than guessing one.
        recent_ctes = f""",
last_in AS (
    SELECT m.sent_at::date AS d, m.intent
    FROM {s}.msg m
    WHERE m.from_addr = %s
      AND EXISTS (SELECT 1 FROM {s}.msg_copy c
                  WHERE c.mid = m.mid AND c.mailbox = %s
                    AND c.folder_class IN ('inbox', 'archive', 'other'))
    ORDER BY m.sent_at DESC NULLS LAST
    LIMIT 1
),
last_out AS (
    SELECT m.sent_at::date AS d, m.intent
    FROM {s}.msg m
    WHERE EXISTS (SELECT 1 FROM {s}.msg_recip r WHERE r.mid = m.mid AND r.addr = %s)
      AND EXISTS (SELECT 1 FROM {s}.msg_copy c
                  WHERE c.mid = m.mid AND c.mailbox = %s
                    AND c.folder_class IN ('sent', 'draft'))
    ORDER BY m.sent_at DESC NULLS LAST
    LIMIT 1
)"""
        recent_select = (",\n       last_in.d AS last_in_at, last_in.intent AS last_in_intent,"
                         "\n       last_out.d AS last_out_at, last_out.intent AS last_out_intent")
        recent_join = "\nLEFT JOIN last_in ON true\nLEFT JOIN last_out ON true"
    return f"""
WITH rel AS (
    SELECT c.kind, c.kind_source, c.approved_by, c.approved_at,
           c.reply_rate::float8 AS reply_rate, c.reply_latency_h::float8 AS reply_latency_h,
           c.initiations, c.first_seen::date AS first_seen, c.last_seen::date AS last_seen,
           e.in_n, e.out_n, e.replied, c.in_junk, c.in_trash,
           d.first_seen::date AS dom_first_seen,
           extract(epoch FROM (now() - e.last_seen)) / 86400.0 AS days_since
    FROM {s}.contact c
    JOIN {s}.rel_effective e ON e.mailbox = c.mailbox AND e.addr = c.addr
    LEFT JOIN {s}.dom d ON d.dom = %s
    WHERE c.mailbox = %s AND c.addr = %s
),
mem AS (
    SELECT shape, n FROM {s}.shape_seen
    WHERE mailbox = %s AND addr = %s AND shape IS NOT NULL
),
agg AS (
    SELECT count(*) AS n_shapes,
           coalesce(array_agg(shape ORDER BY n DESC, shape), ARRAY[]::text[]) AS all_shapes,
           coalesce(array_agg(n ORDER BY n DESC, shape), ARRAY[]::int[]) AS all_ns,
           exists (SELECT 1 FROM mem WHERE shape = %s) AS shape_known,
           exists (SELECT 1 FROM mem WHERE split_part(shape, '|', 1) = %s) AS intent_known
    FROM mem
),
devs AS (
    SELECT coalesce(array_agg(DISTINCT kind ORDER BY kind), ARRAY[]::text[]) AS kinds
    FROM {s}.rel_dev
    WHERE mailbox = %s AND addr = %s
      AND (%s::text IS NULL OR strpos(detail, 'mid=' || %s::text) = 1)
),
twin AS (
    SELECT v2.addr AS twin_addr, 1 - (v.vec <=> v2.vec) AS twin_cos
    FROM {s}.shape_vec v
    JOIN LATERAL (SELECT addr, vec FROM {s}.shape_vec
                  WHERE mailbox = v.mailbox AND mid <> v.mid
                  ORDER BY vec <=> v.vec LIMIT 1) v2 ON true
    WHERE v.mailbox = %s AND v.mid = %s
){recent_ctes}
SELECT rel.*, agg.n_shapes, agg.all_shapes, agg.all_ns, agg.shape_known, agg.intent_known,
       devs.kinds AS dev_kinds, twin.twin_addr, twin.twin_cos{recent_select}
FROM rel CROSS JOIN agg CROSS JOIN devs
LEFT JOIN twin ON true{recent_join}
""".strip()


DOTENV = ""
SECRETS_ENV = ""
# The PG* file holds the COMPOSE coordinates (dokimasia-postgres:5432), which do not resolve
# from the host. The stack publishes the same database on loopback only — 5433 -> 5432 — so a
# host-side caller (the cron worker) needs these.
HOST_PUBLISHED = ("127.0.0.1", "5433")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _dotenv(path: str, name: str) -> str:
    """One `NAME=value` line from a KEY=VALUE file; never exported, never logged."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep and key.strip() == name:
                    return value.strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def _host_side(host: str, port: str) -> tuple[str, str]:
    """Map a container service name to the published loopback coordinates.

    A bare name without a dot (`dokimasia-postgres`) only resolves inside the compose
    network; from the host it is a connection timeout that reads like a broken database.
    An address, an FQDN or `localhost` is taken as written.
    """
    bare = host.strip()
    if bare in _LOCAL_HOSTS or bare.startswith(".") or (":" in bare) or ("." in bare):
        return bare or HOST_PUBLISHED[0], port
    return HOST_PUBLISHED[0], HOST_PUBLISHED[1]


def resolve_dsn(env_name: str = "DOKIMASIA_DSN", *, dotenv: str | None = None,
                secrets_env: str | None = None) -> str | None:
    """The DSN for a caller whose process environment was not handed one (the cron worker).

    Precedence, first hit wins:
    1. `os.environ[env_name]` — the daemon and every test use this;
    2. `$env_name` in the configured `.env` file (`DOKIMASIA_ENV_FILE` / `instance.env_file`);
    3. the PG* keys in the configured secrets file (`DOKIMASIA_SECRETS_FILE` / `instance.secrets_file`),
       assembled as `postgresql://$PGUSER:$PGPASSWORD@HOST:PORT/$PGDATABASE`, URL-quoted, with the
       compose service name mapped to the published loopback coordinates (see HOST_PUBLISHED).

    Returns None when none of the three exists, so the caller degrades like an absent
    baseline rather than guessing a database. The value is never printed or logged.
    """
    from_env = os.environ.get(env_name, "").strip()
    if from_env:
        return from_env
    from . import instance as _instance
    env_path = dotenv if dotenv is not None else (_instance.env_file_path() or DOTENV)
    sec_path = secrets_env if secrets_env is not None else (_instance.secrets_file_path() or SECRETS_ENV)
    from_dotenv = _dotenv(env_path, env_name)
    if from_dotenv:
        return from_dotenv
    from urllib.parse import quote
    pg_keys = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD")
    env_parts = {name: os.environ.get(name, "").strip() for name in pg_keys}
    if all(env_parts.values()):
        return (f"postgresql://{quote(env_parts['PGUSER'], safe='')}:"
                f"{quote(env_parts['PGPASSWORD'], safe='')}"
                f"@{env_parts['PGHOST']}:{env_parts['PGPORT']}/{quote(env_parts['PGDATABASE'], safe='')}")
    parts = {}
    for name in pg_keys:
        value = _dotenv(sec_path, name)
        if not value:
            return None
        parts[name] = value
    host, port = _host_side(parts["PGHOST"], parts["PGPORT"])
    return (f"postgresql://{quote(parts['PGUSER'], safe='')}:"
            f"{quote(parts['PGPASSWORD'], safe='')}"
            f"@{host}:{port}/{quote(parts['PGDATABASE'], safe='')}")


_RUNTIME_ROLE_NAMES = frozenset({"worker", "ops", "monitor"})


def _build_pg_uri(*, user: str, password: str, host: str, port: str, dbname: str) -> str:
    from urllib.parse import quote
    if host.startswith("/"):
        auth = f"{quote(user, safe='')}:{quote(password, safe='')}" if password else quote(user, safe="")
        return f"postgresql://{auth}@/{quote(dbname, safe='')}?host={quote(host, safe='')}&port={quote(port, safe='')}"
    auth = f"{quote(user, safe='')}:{quote(password, safe='')}" if password else quote(user, safe="")
    return f"postgresql://{auth}@{host}:{port}/{quote(dbname, safe='')}"


def resolve_role_dsn(
    role: str,
    *,
    env: dict[str, str] | os._Environ | None = None,
    dotenv: str | None = None,
    secrets_env: str | None = None,
) -> str | None:
    """Resolve a least-privilege runtime PostgreSQL DSN for `worker`, `ops`, or `monitor`.

    Precedence:
    1. `DOKIMASIA_<ROLE>_DSN`
    2. `DOKIMASIA_<ROLE>_PGPASSWORD` + `DOKIMASIA_<ROLE>_PGHOST` (or `PGHOST`),
       `DOKIMASIA_<ROLE>_PGPORT` (or `PGPORT`, default `5432`),
       `DOKIMASIA_<ROLE>_PGDATABASE` (or `PGDATABASE`, default `dokimasia`),
       `DOKIMASIA_<ROLE>_PGUSER` (default `dokimasia_<role>`).
    3. Fallback to `DOKIMASIA_DSN` / `PG*` (from `env` if supplied, else `resolve_dsn()`).
    """
    role_key = (role or "").strip().lower()
    if role_key not in _RUNTIME_ROLE_NAMES:
        raise ValueError(f"unsupported runtime DB role {role!r}; expected one of {sorted(_RUNTIME_ROLE_NAMES)}")
    upper = role_key.upper()
    environ = os.environ if env is None else env

    direct = str(environ.get(f"DOKIMASIA_{upper}_DSN", "")).strip()
    if direct:
        return direct

    role_pw = str(environ.get(f"DOKIMASIA_{upper}_PGPASSWORD", "")).strip()
    if role_pw:
        host = str(environ.get(f"DOKIMASIA_{upper}_PGHOST", "")).strip() or str(environ.get("PGHOST", "")).strip()
        if not host:
            raise RuntimeError(
                f"DOKIMASIA_{upper}_PGPASSWORD is set without DOKIMASIA_{upper}_PGHOST or PGHOST; "
                "refusing silent fallback to owner DB credentials"
            )
        port = (
            str(environ.get(f"DOKIMASIA_{upper}_PGPORT", "")).strip()
            or str(environ.get("PGPORT", "")).strip()
            or "5432"
        )
        dbname = (
            str(environ.get(f"DOKIMASIA_{upper}_PGDATABASE", "")).strip()
            or str(environ.get("PGDATABASE", "")).strip()
            or "dokimasia"
        )
        user = str(environ.get(f"DOKIMASIA_{upper}_PGUSER", "")).strip() or f"dokimasia_{role_key}"
        return _build_pg_uri(user=user, password=role_pw, host=host, port=port, dbname=dbname)

    if env is not None:
        fallback_dsn = str(environ.get("DOKIMASIA_DSN", "")).strip()
        if fallback_dsn:
            return fallback_dsn
        pg_keys = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD")
        parts = {name: str(environ.get(name, "")).strip() for name in pg_keys}
        if all(parts.values()):
            return _build_pg_uri(
                user=parts["PGUSER"],
                password=parts["PGPASSWORD"],
                host=parts["PGHOST"],
                port=parts["PGPORT"],
                dbname=parts["PGDATABASE"],
            )
        return None
    return resolve_dsn(dotenv=dotenv, secrets_env=secrets_env)


class Baseline:
    """Read-only per-mail lookup. Any failure -> None; the daemon keeps running without."""

    def __init__(self, dsn: str | None = None, schema: str = "dokimasia",
                 *, with_recent: bool = False):
        if not re.match(r"^[a-z_][a-z0-9_]*$", schema):
            raise ValueError(f"schema name {schema!r} is not a plain identifier")
        self.dsn = (dsn or "").strip() or None
        self.schema = schema
        self.with_recent = bool(with_recent)
        self._db = None
        self._sql = _lookup_sql(schema, with_recent=self.with_recent)
        self._absent_logged = False

    @classmethod
    def from_env(cls, env_name: str = "DOKIMASIA_DSN", schema: str = "dokimasia",
                 *, with_recent: bool = False) -> "Baseline":
        """The DSN by env-var NAME only — the value never goes in a config file or a log."""
        return cls(os.environ.get(env_name, ""), schema, with_recent=with_recent)

    # --- plumbing ---------------------------------------------------------
    def _connect(self):
        # connect_timeout bounds an outage to seconds instead of the OS TCP timeout; the
        # statement timeout bounds a wedged query the same way. `options` MERGES with a
        # DSN that already carries options (a test schema's search_path survives —
        # verified: both settings hold), so this adds no round trip of its own.
        db = psycopg2.connect(self.dsn, connect_timeout=5, options="-c statement_timeout=3000")
        db.autocommit = True
        db.set_session(readonly=True)          # the baseline cannot write, structurally
        return db

    def _close(self):
        if self._db is not None:
            try:
                self._db.close()
            except Exception:
                pass
            self._db = None

    def close(self) -> None:
        self._close()

    @staticmethod
    def _execute_once(db, sql: str, params: tuple):
        cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        try:
            cur.execute(sql, params)
            return cur.fetchone()
        finally:
            cur.close()

    def _absent(self, reason) -> None:
        """Log the first absence, then stay quiet: a missing baseline is not per-mail news."""
        if not self._absent_logged:
            # The exception TYPE only, never str(exc): a malformed DSN is echoed inside
            # psycopg2's error text, and the DSN holds the database password.
            name = type(reason).__name__ if isinstance(reason, BaseException) else reason
            log.warning("relatie-baseline niet beschikbaar (%s) — gedrag zonder baseline",
                        name)
            self._absent_logged = True
        return None

    # --- the one lookup ---------------------------------------------------
    @staticmethod
    def lookup_current_vector(cur, mailbox, corpus, recipe, query, excluded_mid):
        """Exact direct-vector read; caller has already validated the publication and budget."""
        cur.execute('''SELECT m.shape,count(*) OVER () FROM relation_corpus_item_v2 m
            JOIN shape_vec_v2 v USING(mailbox,recipe_version,mid,input_digest)
            JOIN relation_run_v2 r ON r.id=m.run_id AND r.mailbox=m.mailbox
            JOIN relation_scope_v2 s ON s.mailbox=m.mailbox AND s.collect
            JOIN LATERAL (SELECT period,uidvalidity,state FROM relation_run_v2
                WHERE mailbox=m.mailbox AND folder='INBOX' AND scan_start>=s.activated_at
                ORDER BY id DESC LIMIT 1) active
                ON (active.period,active.uidvalidity)=(r.period,r.uidvalidity)
            WHERE m.run_id=%s AND m.mailbox=%s AND m.recipe_version=%s AND m.mid<>%s
              AND r.folder='INBOX' AND r.scan_start>=s.activated_at
              AND active.state IN ('complete','open')
            ORDER BY v.embedding <=> %s::vector,m.mid LIMIT 1''',
            (corpus,mailbox,recipe,excluded_mid,query))
        return cur.fetchone()

    def has_relation_scope(self, mailbox: str) -> bool:
        """Return True when mailbox is explicitly enrolled in relation_scope_v2 with collect=true."""
        box = (mailbox or '').strip().lower()
        if not box or not self.dsn:
            return False
        s = self.schema
        row = self._read(
            f"""SELECT CASE WHEN to_regclass('{s}.relation_scope_v2') IS NULL THEN false
                ELSE EXISTS (SELECT 1 FROM {s}.relation_scope_v2 WHERE mailbox = %s AND collect)
                END AS enabled""",
            (box,),
        )
        return bool(row and row.get('enabled'))

    def lookup_domain_relation(self, mailbox: str, from_dom: str) -> dict | None:
        """Read-only per-mailbox domain-level relation summary over contact + rel_effective.

        Strictly refuses freemail and multi-tenant shared sender domains. Callers must still
        gate usage on `auth['dmarc'] == 'pass'` and `in_junk == 0` via `eligible_domain_relation()`.
        """
        box = (mailbox or '').strip().lower()
        dom = (from_dom or '').strip().lower().rstrip('.')
        if not box or not dom or is_shared_mailbox_domain(dom):
            return None
        row = self._read(_domain_relation_sql(self.schema), (box, dom))
        if not isinstance(row, dict):
            return None
        addr_count = int(row.get('addr_count') or 0)
        in_n = int(row.get('in_n') or 0)
        out_n = int(row.get('out_n') or 0)
        in_junk = int(row.get('in_junk') or 0)
        if addr_count <= 0 or (in_n <= 0 and out_n <= 0):
            return None
        return {
            'dom': dom,
            'addr_count': addr_count,
            'in_n': in_n,
            'out_n': out_n,
            'in_junk': in_junk,
            'first_seen': row.get('first_seen'),
            'last_seen': row.get('last_seen'),
        }

    def lookup_current(self, mailbox: str, from_addr: str) -> dict:
        """Current relation context for pilot or any relation_scope_v2-enrolled mailbox."""
        box = (mailbox or '').strip().lower()
        if not (relation_pilot(box) or self.has_relation_scope(box)):
            raise ValueError('profile_relation_v1 is limited to enrolled relation mailboxes')
        addr = (from_addr or '').strip().lower()
        row = self._read(_relation_sql(self.schema), (box, box, addr)) or {}
        result: dict[str, Any] = dict(mailbox=box, addr=addr, counts=counting_context(row))
        if row.get('in_junk') is not None:
            result['in_junk'] = int(row['in_junk'] or 0)
        if row.get('kind_source') == 'human':
            result.update(kind=row['kind'], kind_source='human', approved_by=row['approved_by'])
        if result['counts']['status'] == 'actueel' and row.get('first_seen'):
            result['first_seen'] = row['first_seen'].date()
        if addr and self.dsn:
            v2_row = self._read(_relation_v2_sql(self.schema), (addr, box))
            if isinstance(v2_row, dict):
                v2 = extract_v2_claims(v2_row, v2_row.get('claims'), v2_row.get('observed_at'))
                if v2:
                    result['v2_claims'] = v2
            hist_row = self._read(_sender_history_sql(self.schema), (box, addr))
            if isinstance(hist_row, dict) and int(hist_row.get('safe_n') or 0) > 0:
                rspamd_n = int(hist_row.get('rspamd_n') or 0)
                med = hist_row.get('rspamd_median')
                result['mail_history'] = {
                    'safe_n': int(hist_row['safe_n']),
                    'safe_bills_n': int(hist_row.get('safe_bills_n') or 0),
                    'first_seen': hist_row.get('first_seen'),
                    'rspamd_n': rspamd_n,
                    'rspamd_median': round(float(med), 2) if (rspamd_n >= 3 and med is not None) else None,
                }
        return result

    def lookup(self, mailbox: str, from_addr: str, from_dom: str = "",
               *, shape: str | None = None, intent: str | None = None,
               mid: str | None = None) -> dict | None:
        """Legacy analysis and live lookup OUTSIDE the pilot scope.

        `shape`/`intent`: the live mail's rule-decided signature (see live_shape) — when
        the sender's memory holds neither, the lookup derives nieuwe_vorm and/or
        intentie_verschuiving for THIS mail. `mid`: sha256(Message-ID)[:32] — deviations
        are filtered to the rows recorded for this exact message; None returns the
        sender-level kinds.
        """
        mailbox = (mailbox or "").strip().lower()
        addr = (from_addr or "").strip().lower()
        if not mailbox or not addr:
            return self._absent("geen postvak of afzender")
        params = ((from_dom or "").strip().lower(), mailbox, addr,
                  mailbox, addr,
                  shape or "", intent or "",
                  mailbox, addr, mid, mid,
                  mailbox, mid or "")
        if self.with_recent:
            params += (addr, mailbox, addr, mailbox)
        row = self._read(self._sql, params)
        if not row:
            return self._absent("geen relatie bekend")
        return self._as_dict(row, mailbox=mailbox, addr=addr,
                             live_shape=bool(shape), live_intent=bool(intent))

    def _read(self, sql, params):
        if self.dsn is None:
            return self._absent("geen DSN geconfigureerd")
        try:
            if self._db is None:
                self._db = self._connect()
            try:
                return self._execute_once(self._db, sql, params)
            except Exception:
                # A connection that already existed may simply be stale (idle overnight, a
                # server restart): one reconnect, one retry. A FRESH connection that
                # fails is a real outage and returns None at once — no per-mail retry
                # storm while the database is down.
                self._close()
                self._db = self._connect()
                return self._execute_once(self._db, sql, params)
        except Exception as exc:               # connection error, SQL error, anything
            self._close()                      # a dead connection must not outlive its error
            return self._absent(exc)

    def _as_dict(self, row: dict, *, mailbox: str, addr: str,
                 live_shape: bool, live_intent: bool) -> dict:
        shapes = list(row["all_shapes"] or [])
        ns = list(row["all_ns"] or [])
        n_shapes = int(row["n_shapes"] or 0)
        kinds: list[str] = [k for k in (row["dev_kinds"] or []) if k]
        # The live deviations of THIS mail: only derivable when the sender HAS a labelled
        # memory (an empty memory proves nothing) and the live signature is real.
        if n_shapes > 0 and live_shape and not row["shape_known"]:
            if "nieuwe_vorm" not in kinds:
                kinds.insert(0, "nieuwe_vorm")
        if n_shapes > 0 and live_intent and not row["intent_known"]:
            if "intentie_verschuiving" not in kinds:
                kinds.insert(0, "intentie_verschuiving")
        days = row["days_since"]
        return {
            "mailbox": mailbox,
            "addr": addr,
            "kind": row["kind"] or "onbekend",
            "kind_source": row.get("kind_source") or "",
            "approved_by": row.get("approved_by"),
            "approved_at": row.get("approved_at"),
            "in_n": int(row["in_n"] or 0),
            "out_n": int(row["out_n"] or 0),
            # Behavioural counters, straight off the contact row (junk and trash are never
            # relation evidence, but "always bins this sender" is what a dossier wants).
            "in_junk": int(row["in_junk"] or 0),
            "in_trash": int(row["in_trash"] or 0),
            "replied": bool(row["replied"]),
            "reply_rate": float(row["reply_rate"] or 0.0),
            "reply_latency_h": (float(row["reply_latency_h"])
                                if row["reply_latency_h"] is not None else None),
            "initiations": int(row["initiations"] or 0),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "days_since": float(days) if days is not None else None,
            "dormant": bool(days is not None and days > DORMANT_DAYS),
            "n_shapes": n_shapes,
            "shapes_top": [(s, int(n)) for s, n in zip(shapes[:3], ns[:3])],
            "dev_kinds": kinds,
            # Newest mail per direction: (date, intent) or None when that way has no mail.
            # Only present with `with_recent=True` (the dossier's lookup).
            "last_in": ({"at": row["last_in_at"], "intent": row["last_in_intent"]}
                        if row.get("last_in_at") else None),
            "last_out": ({"at": row["last_out_at"], "intent": row["last_out_intent"]}
                         if row.get("last_out_at") else None),
            "twin": ({"addr": row["twin_addr"], "cosine": float(row["twin_cos"])}
                     if row["twin_addr"] else None),
            "dom_first_seen": row["dom_first_seen"],
        }
