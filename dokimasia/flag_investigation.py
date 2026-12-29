"""Read-only second pass; only the caller's committed ledger may lower a flag."""
from collections.abc import Iterator
import json
import re
import uuid
from typing import Any, NamedTuple

from . import decision_trace as trace
from . import attachment_channel, bills, features, passive_intel, rdap, review_trace, signals, telemetry, virustotal
from .decision_explanation import NEW_SHAPE, SHAPE
from .public_suffix import registrable_domain

BUDGET = 10


def public_registration(domain):
    return (domain and domain == registrable_domain(domain, include_private=False, require_known_suffix=True)
            and domain == registrable_domain(domain) and virustotal.public_host('https://' + domain) == domain)


def required(decision, sig):
    return bool(decision.alert or decision.action != 'none' or sig.get('raises'))


def dossier(decision, sig) -> dict[str, Any]:
    first = dict(level=decision.level, action=decision.action, route=decision.route,
                 reasons=decision.reasons, bill=bills.has_invoice_data(decision.bill), colour=decision.colour)
    return dict(id=uuid.uuid4().hex, version=1, first=first,
                floor=sig['floor'], raises=sig.get('raises', []), verdict='onbeslist',
                summary='Geen positief bewijs dat de waarschuwing verklaart.',
                outcome='mens', rule=None, checks=[])


def dns_address(domain: str) -> bool | None:
    """Check for an A record through the configured bounded resolver. None means unavailable."""
    if not public_registration(domain):
        return None
    records = passive_intel._udp_dns_query(domain, "A")
    return bool(records) if records is not None else None


def _resolve_db_timezone(cur, fallback_tz: str) -> str:
    cur.execute("SELECT to_regclass('dokimasia.decision_notice_hours') IS NOT NULL")
    row = cur.fetchone()
    if row and row[0]:
        cur.execute(
            "SELECT COALESCE((SELECT timezone FROM dokimasia.decision_notice_hours WHERE singleton), %s)",
            (fallback_tz,),
        )
        tz_row = cur.fetchone()
        if tz_row and tz_row[0]:
            return str(tz_row[0])
    return fallback_tz


def reserve(store, *, uid, validity):
    # Commit the claim before dispatch, even if the caller later crashes. Never
    # repeat external work for the same incident/day; failed calls still count.
    from . import instance as _instance
    fallback_tz = _instance.current_instance().instance.timezone if _instance.has_explicit_instance() else 'UTC'
    with store.db, store.db.cursor() as cur:
        tz_name = _resolve_db_timezone(cur, fallback_tz)
        cur.execute('SELECT (clock_timestamp() AT TIME ZONE %s)::date', (tz_name,))
        day, = cur.fetchone()
        cur.execute('SELECT pg_advisory_xact_lock(745647, hashtext(%s))', (store.mailbox,))
        tz_name_after = _resolve_db_timezone(cur, fallback_tz)
        cur.execute('SELECT (clock_timestamp() AT TIME ZONE %s)::date', (tz_name_after,))
        if cur.fetchone()[0] != day:
            return 'day_changed'
        cur.execute('SELECT uidvalidity, uid FROM flag_deepening WHERE mailbox=%s AND day=%s',
                    (store.mailbox, day))
        claims = cur.fetchall()
        if (validity, uid) in claims:
            return 'already'
        if len(claims) >= BUDGET:
            return 'limit'
        cur.execute('INSERT INTO flag_deepening(mailbox,day,uidvalidity,uid) VALUES (%s,%s,%s,%s)',
                    (store.mailbox, day, validity, uid))
        return 'claimed'


def _signed_list(msg, edge, own):
    """Match an aligned, full-body DKIM pass to a signature covering List-Id."""
    signatures = msg.get_all('DKIM-Signature', [])
    for clause in edge.dkim_passes:
        domains = clause.values('header.d')
        prefixes = clause.values('header.b')
        if len(domains) != 1 or len(prefixes) != 1:
            continue
        domain = features._extract_ar_domain(domains[0], allow_address=False)
        prefix = features._clean_ar_token(prefixes[0])
        if (not domain or registrable_domain(domain) != own
                or not re.fullmatch(r'[A-Za-z0-9+/]{8,}=*', prefix)):
            continue
        matches = []
        for field in signatures:
            pairs = [item.strip().split('=', 1) for item in str(field).split(';') if item.strip()]
            if any(len(item) != 2 for item in pairs):
                continue
            tags = {k.strip().lower(): re.sub(r'\s+', '', v) for k, v in pairs}
            if (len(tags) == len(pairs) and tags.get('d', '').lower().rstrip('.') == domain
                    and tags.get('b', '').startswith(prefix)):
                matches.append(tags)
        if len(matches) == 1 and 'l' not in matches[0] and {'from', 'list-id'} <= set(matches[0].get('h', '').lower().split(':')):
            return True
    return False


def _two_way_counts(relation: dict | None) -> tuple[int, int]:
    """Return verified (in_n, out_n) from either profile_relation_v1 or legacy relation dict."""
    if not isinstance(relation, dict):
        return 0, 0
    counts = relation.get('counts')
    if isinstance(counts, dict) and counts.get('version') == 'profile_relation_v1':
        if counts.get('status') == 'actueel' and isinstance(counts.get('in_n'), int) and isinstance(counts.get('out_n'), int):
            return int(counts['in_n']), int(counts['out_n'])
        return 0, 0
    return int(relation.get('in_n') or 0), int(relation.get('out_n') or 0)


class LoweringDecision(NamedTuple):
    blocked_reason: str | None
    explanation: str
    blocked_reasons: list[str]

    @property
    def allowed(self) -> bool:
        return self.blocked_reason is None


def ai_lowering_allowed(**kwargs) -> tuple[bool, str]:
    """Keep the original second-opinion interface and explanation."""
    decision = evaluate_lowering(**kwargs)
    telemetry.event("lowering", "ok" if decision.allowed else "blocked", 0,
                    blocker=decision.blocked_reason, blocked_reasons=decision.blocked_reasons,
                    evidence_routes=["ai_lowering_success" if decision.allowed else "ai_lowering_evaluated"])
    trace.check("opinion_lowering", "triggered" if decision.allowed else "suppressed",
                decision.blocked_reason or "ai_lowering_allowed")
    return decision.allowed, decision.explanation


def collect_vetoes[T](checks: Iterator[T]) -> list[T]:
    """The first veto decides. Only subsequent checks are best-effort diagnostics."""
    first = next(checks, None)
    if first is None:
        return []
    reasons = [first]
    try:
        reasons.extend(checks)
    except Exception:
        # A malformed optional input must never undo a veto or expose its contents.
        pass
    return reasons


def evaluate_lowering(**kwargs) -> LoweringDecision:
    """Preserve the first explanation while recording each independent blocker once."""
    vetoes = collect_vetoes(_lowering_blockers(**kwargs))
    if not vetoes:
        return LoweringDecision(None, '', [])
    reason, explanation = vetoes[0]
    return LoweringDecision(reason, explanation, list(dict.fromkeys(code for code, _ in vetoes)))


def _lowering_blockers(*, report: dict, sig: dict, verdict, payment: dict,
                        pub_intel: dict | None = None,
                        relation: dict | None = None,
                        domain_relation: dict | None = None,
                        brand_verified: bool = False,
                        bill_warning=None,
                        links=None,
                        link_history=None,
                        allow_model_suspicious: bool = False) -> Iterator[tuple[str, str]]:
    """Strict safety guardrails: AI second-opinion may only lower soft level-1 review flags."""
    lvl = report['first']['level']
    elevated = lvl != 1 and not (allow_model_suspicious and lvl == 2)
    if review_trace.guard("elevated_level", elevated):
        yield 'elevated_level', 'verhoogd risiconiveau (suspicious/phishing)'
    if review_trace.guard("hard_signal", sig.get('hard') or sig.get('hard_hits')):
        yield 'hard_signal', 'hard risicosignaal aanwezig'
    if review_trace.guard("young_domain", report.get('rdap_young')):
        yield 'young_domain', 'jong domein (<90 dagen)'
    pay = payment or {}
    if review_trace.guard("changed_iban", pay.get('changed')):
        yield 'changed_iban', 'IBAN-afwijking aanwezig'
    if review_trace.guard("invoice_anomaly", bill_warning):
        yield 'invoice_anomaly', 'factuurafwijking aanwezig'
    anchors = {''.join(str(a).split()).upper() for a in (pay.get('anchors') or ()) if a}
    bill = getattr(verdict, 'bill', None) or {}
    bill_iban = ''.join(str(bill.get('iban') or '').split()).upper() if isinstance(bill, dict) else ''
    passive_iban = bool(not report['first'].get('bill') and bills.is_passive_iban(verdict, pay))
    if pay.get('accounts') and not passive_iban:
        account_ibans = {''.join(str(a.get('iban') or '').split()).upper()
                         for a in pay['accounts'] if isinstance(a, dict)}
        unanchored = (pay.get('anchor_status') != 'verified' or pay.get('unknown_accounts')
                      or pay.get('uncertain') or not account_ibans or not account_ibans.issubset(anchors))
        if review_trace.guard("unanchored_iban", unanchored):
            yield 'unanchored_iban', 'ongeankerd IBAN aanwezig'
    if review_trace.guard("unanchored_iban", bill_iban and (pay.get('uncertain') or bill_iban not in anchors)):
        yield 'unanchored_iban', 'ongeankerd IBAN aanwezig'
    asks = verdict.asks_for or {}
    is_bill_or_payment = bool(
        report['first'].get('bill')
        or (not passive_iban and bills.is_payment_context(verdict, payment))
    )
    if is_bill_or_payment:
        if review_trace.guard("payment_spam_score", sig.get('rspamd_caught')):
            yield 'payment_spam_score', 'Rspamd-drempel overschreden bij betaal-/factuurmail'
        if review_trace.guard("payment_attachment_unreadable", attachment_channel.has_blocking_coverage_gap(
            pay.get('attachment_coverage')
        )):
            yield 'payment_attachment_unreadable', 'onleesbare bijlage bij betaal-/factuurmail'
        if links:
            from . import escalation
            sender_domain = (sig.get('facts') or {}).get('from_domain') or ''
            external = escalation._has_external_payment_link(links, sender_domain, link_history, exact_history=True)
            if review_trace.guard("external_payment_link", external):
                yield 'external_payment_link', 'externe betaallink aanwezig'
    blocked_asks = [k for k in ('credentials', 'personal_data', 'off_channel')
                    if review_trace.guard(f"{k}_requested", asks.get(k))]
    if blocked_asks:
        # Keep the legacy combined explanation, with one diagnostic code per request.
        for ask in blocked_asks:
            yield f'{ask}_requested', 'actief verzoek: ' + ', '.join(blocked_asks)
    if review_trace.guard("manual_payment_request", getattr(verdict, 'payment_kind', 'none') == 'manual_payment_request'):
        yield 'manual_payment_request', 'actief verzoek: payment'
    if asks.get('payment') and review_trace.guard("payment_request", getattr(verdict, 'category', '') != 'bill'):
        yield 'payment_request', 'actief verzoek: payment'
    elif asks.get('payment'):
        from .baseline import human_trusted, is_shared_mailbox_domain
        in_n, out_n = _two_way_counts(relation)
        in_junk = int((relation or {}).get('in_junk') or 0) if isinstance(relation, dict) else 0
        hist_in = int(sig.get('history_hits') or 0)
        hist_out = int(sig.get('sent_to') or 0)
        rel_kind = (relation or {}).get('kind') if isinstance(relation, dict) else None
        rel_source = (relation or {}).get('kind_source') if isinstance(relation, dict) else None
        auth = sig.get('auth') or {}
        dom_name = str(domain_relation.get('dom') or '') if isinstance(domain_relation, dict) else ''
        dom_ok = bool(
            isinstance(domain_relation, dict)
            and auth.get('dmarc') == 'pass'
            and not is_shared_mailbox_domain(dom_name)
            and int(domain_relation.get('in_n') or 0) >= 5
            and int(domain_relation.get('in_junk') or 0) == 0
        )
        established_relation = bool(
            sig.get('trusted_bill')
            or human_trusted(rel_kind, rel_source)
            or (brand_verified and in_junk == 0 and (in_n >= 2 or hist_in >= 2))
            or (in_junk == 0 and (in_n >= 3 or out_n >= 1 or hist_in >= 3 or hist_out >= 1))
            or dom_ok
        )
        trace.check("payment_relationship", "triggered" if established_relation else "insufficient_evidence",
                    "relationship_established" if established_relation else "payment_request_unknown_sender",
                    baseline="established" if established_relation else "insufficient")
        if not established_relation:
            yield 'payment_request_unknown_sender', 'actief verzoek: payment (onbekende afzender)'
    from . import public_intel as _public_intel
    pi_cls = _public_intel.classify_public_intel(pub_intel, signal_codes=sig.get("signal_codes"))
    pi_blocked = False
    if pi_cls["hard_block"] or pi_cls["unclassified_legacy"]:
        pi_blocked = True
    elif pi_cls["has_soft_hit"]:
        if pi_cls["soft_disposable"]:
            rel_in_pi, rel_out_pi = _two_way_counts(relation)
            rel_junk_pi = int((relation or {}).get('in_junk') or 0) if isinstance(relation, dict) else 0
            if not (rel_in_pi >= 1 and rel_out_pi >= 1 and rel_junk_pi == 0):
                pi_blocked = True
        if pi_cls["soft_link_hosts"]:
            hist_hosts = {str(h).strip().lower().rstrip('.') for h in (link_history or ()) if h}
            if not all(h in hist_hosts for h in pi_cls["soft_link_hosts"]):
                pi_blocked = True
    if review_trace.guard("public_intel_match", pi_blocked):
        yield 'public_intel_match', 'publieke dreigingslijst-treffer'
    auth = sig.get('auth') or {}
    dmarc_failed = auth.get('dmarc') == 'fail'
    if is_bill_or_payment:
        auth_ok = bills.payment_auth_satisfied(
            auth,
            verified_anchor_match=bills.verified_anchor_matches_payment(verdict, pay),
        )
    else:
        auth_ok = bool(
            (not dmarc_failed and (auth.get('dkim') == 'pass' or auth.get('dmarc') == 'pass'))
            or auth.get('local_submission')
            or auth.get('local_mta_injected')
        )
    if review_trace.guard("sender_auth_unverified", not auth_ok):
        yield 'sender_auth_unverified', 'geen bevestigde DKIM/DMARC-authenticatie'


def local(*, report, msg, facts, sig, verdict, relation, payment, vt, history, links,
          attachments, verify_floor, authserv):
    """Deterministic lowering for proven benign soft flags (List-Id delta or two-way correspondence)."""
    counts = (relation or {}).get('counts')
    local_history = dict(source='lokale afzenderhistorie', links=sorted(set(links['hosts']) & history))
    if counts is None:
        local_history['shapes'] = (relation or {}).get('shapes_top', [])
    else:
        local_history['profile_relation'] = counts
    report['checks'] = [local_history,
                        dict(source='lokale betaalcontrole', changed=bool(payment.get('changed')),
                             accounts=len(payment.get('accounts') or ()), anchor=payment.get('anchor_status')),
                        dict(source='VirusTotal uit eerste ronde', findings=vt)]
    hard_hits = sig.get('hard_hits') or []
    hit = next((v for v in vt if v.get('status') == 'ok' and
                any(h.startswith(f"virustotal: {v.get('host')} ") for h in hard_hits)), None)
    if hit:
        trace.check("local_lowering", "suppressed", "public_intel_match")
        report.update(verdict='schadelijk', summary=f"VirusTotal: {hit['malicious']} scanners melden misbruik bij {hit['host']}.")
        return None
    if sig.get('hard') or sig.get('hard_hits'):
        trace.check("local_lowering", "suppressed", "hard_signal")
        report.update(verdict='verdacht', summary='Hard signaal blijft staan: ' + '; '.join(sig.get('hard_hits') or ['hard pad']))
        return None
    if report['first']['level'] == 0 and report['first']['action'] != 'none' and not report['raises']:
        trace.check("local_lowering", "skipped", "shape_marker")
        report.update(outcome='markering', summary='Alleen een vormmarkering; geen verhoogd risiconiveau.')
        return None
    if report['first']['level'] >= 2 or payment.get('changed'):
        report.update(verdict='verdacht', summary='Verhoogd risico; controleer de oorspronkelijke signalen.')
    raises = report['raises']
    if (len(raises) != 1 or raises[0]['before'] != 'safe'
            or raises[0]['floor'] != 'review' or sig['floor'] != 'review' or report['first']['level'] != 1
            or verdict.verdict != 'safe' or not verdict.shape_requests_complete
            or any(verdict.asks_for.get(k) is not False for k in signals.SHAPE_REQUESTS)
            or payment.get('changed') or payment.get('accounts') or payment.get('attachment_coverage') or attachments
            or report['first']['bill'] or bills.is_payment_context(verdict, payment) or not verify_floor()):
        trace.check("local_lowering", "no_match", "local_proof_unavailable")
        return None
    own = registrable_domain(facts['from_domain'], require_known_suffix=True)
    auth = sig['auth']

    # Path A: Proven two-way correspondence on a soft shape/uncertainty flag with clean auth + negative Rspamd.
    soft_hits = raises[0].get('hits') or []
    is_soft_flag = soft_hits == [NEW_SHAPE] or all(str(h).startswith('te weinig data:') for h in soft_hits)
    in_n, out_n = _two_way_counts(relation)
    rel_in_junk = int((relation or {}).get('in_junk') or 0) if isinstance(relation, dict) else 0
    rel_blocked = bool(
        isinstance(relation, dict)
        and signals.human_blocked(relation.get('kind'), relation.get('kind_source'))
    )
    rspamd = sig.get('rspamd') or {}
    rspamd_present = bool(rspamd.get('present'))
    spam_score = rspamd.get('score') if rspamd_present else None
    auth_strong = bool(
        (auth.get('dkim') == 'pass' and auth.get('dmarc') == 'pass')
        or auth.get('local_submission') or auth.get('local_mta_injected')
    )
    links_safe = (
        not links['incomplete'] and not links['redirects']
        and all((registrable_domain(h) == own or h in history) for h in links['hosts'])
    )
    if not is_soft_flag:
        trace.check("two_way_lowering", "skipped", "not_applicable")
    elif in_n < 2 or out_n < 1 or rel_in_junk > 0 or rel_blocked:
        trace.check("two_way_lowering", "insufficient_evidence", "baseline_insufficient",
                    baseline="insufficient" if in_n or out_n else "absent")
    else:
        confidence = verdict.confidence
        confident = confidence >= 0.85
        review_trace.comparison("two_way_lowering", confident, confidence, 0.85, baseline="established")
        spam_ok = (not rspamd_present) or (spam_score is not None and float(spam_score) < 0.0)
        if confident and auth_strong and spam_ok and not sig.get('rspamd_caught') and links_safe:
            trace.check("local_lowering", "triggered", "two_way_contact")
            proof = dict(
                form='tweerichtings-correspondentie',
                method='deterministic',
                sender_domain=own or facts.get('from_domain', ''),
                in_n=in_n,
                out_n=out_n,
                check=(
                    'Actieve tweerichtingsrelatie, DKIM/DMARC-pass, negatieve Rspamd-score en geen verzoeken'
                    if rspamd_present and spam_score is not None
                    else 'Actieve tweerichtingsrelatie, DKIM/DMARC-pass en geen verzoeken (zonder Rspamd)'
                ),
            )
            if rspamd_present and spam_score is not None:
                proof['spam_score'] = float(spam_score)
            return proof

        if confident:
            trace.check("local_lowering", "insufficient_evidence" if (rspamd_present and spam_score is None) else "no_match",
                        "sender_auth_unverified" if not auth_strong else "local_proof_unavailable")

    # Path B: Solitary nieuwe_vorm caused solely by a DKIM-signed List-Id with first-party links.
    if raises[0]['hits'] != [NEW_SHAPE]:
        trace.check("signed_list_lowering", "skipped", "not_applicable")
        return None
    # Use a single trusted stamp with an exact authserv-id token, not a prefix
    # and not values combined from different header instances.
    from .features import trusted_auth_results
    edge = trusted_auth_results(msg, authserv)
    if (not own or edge.duplicate_stamp or not auth.get('stamped') or auth.get('dkim') != 'pass'
            or auth.get('dmarc') != 'pass' or edge.dmarc != 'pass' or edge.dkim != 'pass'
            or not _signed_list(msg, edge, own)
            or links['incomplete'] or links['redirects'] or not links['hosts']):
        trace.check("signed_list_lowering", "no_match", "local_proof_unavailable")
        return None
    if any(registrable_domain(h) != own for h in links['hosts']):
        trace.check("signed_list_lowering", "no_match", "local_proof_unavailable")
        return None
    # The rule measured List-Id, not link count. Prove the *actual* delta:
    # compare shape components and require a matching tenant in the new List-Id.
    previous = ((relation or {}).get('shapes_top')
                or ((relation or {}).get('v2_claims') or {}).get('shapes_top') or [])
    from .baseline import live_shape
    from .taxonomy import normalize_intent

    def _canon_form(raw_form: str) -> str:
        head, sep, tail = raw_form.partition('|')
        if not sep:
            return raw_form
        canon = normalize_intent(head)
        return f'{canon}{sep}{tail}' if canon else raw_form

    shape, _ = live_shape(msg, facts['from_addr'], facts['registrable_domain'])
    now = SHAPE.fullmatch(shape or '')
    if not now or now[3] != '1' or not previous:
        trace.check("signed_list_lowering", "no_match" if previous else "insufficient_evidence",
                    "local_proof_unavailable" if previous else "baseline_missing")
        return None
    if not all((before := SHAPE.fullmatch(form)) and before[3] == '0'
               and _canon_form(form).replace('|a'+before[2]+'l0|', '|a'+before[2]+'l1|', 1) == shape
               for form, _ in previous):
        trace.check("signed_list_lowering", "no_match", "local_proof_unavailable")
        return None
    listing = msg.get_all('List-Id', [])
    list_id = re.fullmatch(r'[^<>]*<([A-Za-z0-9.-]+)>\s*', str(listing[0])) if len(listing) == 1 else None
    if not list_id or registrable_domain(list_id[1]) != own:
        trace.check("signed_list_lowering", "no_match", "local_proof_unavailable")
        return None
    trace.check("signed_list_lowering", "triggered", "signed_list", baseline="matched")
    return dict(form='linkdomein-eigen-domein', sender_domain=own, links=links['hosts'],
                list_id=list_id[1], previous_shapes=previous, check='DKIM/DMARC-pass op lokaal edge-stempel en hetzelfde registrabele domein')


def audit(store, *, validity, uid, report, proof):
    """Caller owns the ledger transaction; lack of INSERT can never suppress a card."""
    rule_name = report.get('rule') or ('review_floor' if report.get('raises') else 'model_review')
    orig_reasons = (report['raises'][0]['reasons'] if report.get('raises')
                    else (report.get('first') or {}).get('reasons') or [])
    result = dict(uid=uid, uidvalidity=validity, rule=rule_name,
                  original_reason=orig_reasons, evidence=proof,
                  dossier_id=report['id'], pattern_key=f"{rule_name}|{proof['form']}")
    with store.db.cursor() as cur:
        cur.execute('''INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,choice,result)
                    VALUES ('dokimasia:flag-investigation',%s,'mail',%s,1,'lower_floor',%s)''',
                    (store.mailbox, f'{validity}:{uid}', json.dumps(result, ensure_ascii=False)))
        if cur.rowcount != 1:
            raise RuntimeError('missing lowering audit row')
    return result


def investigate(store, *, uid, validity, msg, facts, sig, decision, verdict, relation, payment, vt,
                message_id, attachments, verify_floor, authserv, own_domain, allow_dns=True,
                allow_rdap=True, ai_reviewer=None, pub_intel=None, learned_spam=False,
                domain_relation=None, brand_verified=False, bill_warning=None,
                imap_context=None, link_history=None, current_links=None):
    report = dossier(decision, sig)
    links = signals.shape_link_evidence(msg, vt)
    history = (link_history if link_history is not None
               else store.shape_link_history(facts['from_addr'], message_id))
    proof = local(report=report, msg=msg, facts=facts, sig=sig, verdict=verdict, relation=relation,
                  payment=payment, vt=vt, history=history, links=links, attachments=attachments,
                  verify_floor=verify_floor, authserv=authserv)
    report['rule'] = ('nieuwe_vorm' if any(NEW_SHAPE in r['hits'] for r in report['raises']) else None)
    if proof or report['outcome'] == 'markering' or report['verdict'] == 'schadelijk':
        blocker = "local_proof" if proof else "hard_signal" if report["verdict"] == "schadelijk" else None
        trace.check("second_opinion", "skipped", blocker or "shape_marker")
        telemetry.event("second_opinion", "skipped", 0, blocker=blocker)
        return report, proof
    if isinstance(imap_context, dict) and (
        imap_context.get('thread_messages') or imap_context.get('sender_messages')
        or imap_context.get('org_peer_messages') or imap_context.get('body_search_messages')
    ):
        sent_proof = imap_context.get('sent_solicitation_proof') or {}
        report['checks'].append(dict(
            source='IMAP gesprekscontext',
            thread_n=len(imap_context.get('thread_messages') or ()),
            sender_n=len(imap_context.get('sender_messages') or ()),
            org_n=len(imap_context.get('org_peer_messages') or ()),
            body_n=len(imap_context.get('body_search_messages') or ()),
            sent_solicitation=bool(sent_proof.get('verified')),
            truncated=bool(imap_context.get('truncated')),
        ))
    # One unresolved public tenant per mail; no personalised full hostname,
    # redirect targets, URL components, or private sender domain leave the host.
    sender = registrable_domain(facts['from_domain'])
    private = registrable_domain(own_domain)
    checked = {registrable_domain(v['host']) for v in vt if v.get('status') == 'ok' and v.get('host')}
    targets = sorted({d for h in links['hosts'] if (d := registrable_domain(h))
                      and d not in {sender, private} and d not in checked and public_registration(d)})
    if allow_dns and validity and not links['redirects']:
        if targets:
            claim = reserve(store, uid=uid, validity=validity)
            if claim != 'claimed':
                telemetry.event('dns', 'limit' if claim == 'limit' else 'skipped', 0)
            if claim == 'limit':
                report['summary'] += ' Extern dagbudget bereikt (10/10); jij beslist.'
            elif claim == 'claimed':
                with telemetry.span("dns") as step:
                    resolved = dns_address(targets[0])
                    step.finish("unavailable" if resolved is None else "ok")
                report['checks'].append(dict(source='DNS A', domain=targets[0], answered=resolved))
                result = {True: 'adres gevonden', False: 'geen A-record', None: 'geen bruikbaar antwoord'}
                report['summary'] += f' DNS voor {targets[0]}: {result[resolved]}.'
                report['summary'] += ' Dit bewijst geen eigendom of veiligheid.'
            else:
                report['summary'] += ' Geen nieuwe externe controle; jij beslist.'
    # Rank 5b: cached RDAP domain-age lookup (domain-only, 7d cache, 15/day/mailbox quota).
    if allow_rdap and allow_dns:
        in_n, out_n = _two_way_counts(relation)
        cold = not history and not (in_n or out_n)
        rdap_target = None
        sender_full = (facts.get('from_domain') or sender or '').strip().lower()
        if (
            cold and sender and not facts.get('freemail') and sender != private
            and not features.is_shared_mailbox_domain(sender_full)
            and not features.is_multi_tenant_host(sender_full)
            and public_registration(sender)
        ):
            rdap_target = sender
        elif targets:
            rdap_target = targets[0]
        if rdap_target:
            rdap_res = rdap.lookup_domain_age(store, rdap_target)
            if rdap_res.get('status') == 'ok':
                report['checks'].append(dict(
                    source='RDAP domeinleeftijd',
                    domain=rdap_target,
                    age_days=rdap_res['age_days'],
                    created_at=rdap_res['created_at'],
                    cached=bool(rdap_res.get('cached')),
                ))
                if rdap_res.get('young'):
                    report['rdap_young'] = True
                    report['rdap_domain'] = rdap_target
                    report['rdap_age_days'] = rdap_res['age_days']
                    report['verdict'] = 'verdacht'
                    report['summary'] += (
                        f" Domein {rdap_target} is pas {rdap_res['age_days']} dagen geleden "
                        f"geregistreerd (<{rdap.YOUNG_DOMAIN_DAYS} dagen)."
                    )
    # Fase 2 AI second-opinion: independent LLM review that can explain the flag,
    # escalate high-confidence suspicious findings, and lower soft level-1 review flags
    # when all safety guardrails pass.
    if (ai_reviewer is not None and not sig.get('hard') and not sig.get('hard_hits')
            and not report.get('rdap_young') and not learned_spam):
        ai = None
        ai_error = ''
        try:
            with telemetry.span("second_opinion") as step:
                ai = ai_reviewer(report)
                if isinstance(ai, dict) and ai.get("verdict") in ("legitiem", "onbeslist", "verdacht"):
                    step.finish("ok", opinion=ai["verdict"])
                else:
                    step.finish("unavailable" if ai is None or isinstance(ai, dict) and ai.get("error") else "invalid")
        except Exception as exc:
            ai = None
            ai_error = type(exc).__name__
        if isinstance(ai, dict) and ai.get('verdict') in ('legitiem', 'onbeslist', 'verdacht'):
            conf = float(ai.get('confidence') or 0.0)
            summary = str(ai.get('summary') or '').strip()
            reasoning = [str(r) for r in (ai.get('reasoning') or ()) if str(r).strip()]
            report['checks'].append(dict(
                source='AI second-opinion',
                verdict=ai['verdict'],
                confidence=conf,
                model=ai.get('model') or '',
                summary=summary,
                reasoning=reasoning,
            ))
            report['ai_review'] = dict(
                verdict=ai['verdict'], confidence=conf, model=ai.get('model') or '',
                summary=summary, reasoning=reasoning, lowered=False, blocked_reason='',
            )
            trace.check("second_opinion", "triggered", "opinion_received", confidence=conf)
            recommend_clear = ai['verdict'] == 'legitiem' and conf >= 0.85
            if ai['verdict'] == 'legitiem':
                review_trace.comparison("opinion_lowering", recommend_clear, conf, 0.85)
            if recommend_clear:
                msg_links = (current_links if current_links is not None else
                             features.extract_links(msg, max_links=50, include_plain=True))
                matched_hosts = {features.safe_url_hostname(link.get("href")) for link in msg_links} & history
                allowed, block_reason = ai_lowering_allowed(
                    report=report, sig=sig, verdict=verdict, payment=payment,
                    pub_intel=pub_intel, relation=relation,
                    domain_relation=domain_relation, brand_verified=brand_verified,
                    bill_warning=bill_warning,
                    links=msg_links, link_history=matched_hosts,
                )
                if allowed:
                    sent_proof = (imap_context or {}).get('sent_solicitation_proof') or {}
                    report['ai_review']['lowered'] = True
                    lower_proof = dict(
                        form='ai-second-opinion', method='ai_second_opinion',
                        model=ai.get('model') or '', confidence=conf,
                        summary=summary, reasoning=reasoning,
                    )
                    if sent_proof.get('verified'):
                        lower_proof['sent_solicitation_verified'] = True
                    trace.transition("opinion_recommendation", "opinion_clear", confidence=conf)
                    return report, lower_proof
                trace.transition("opinion_recommendation", "no_deterministic_lowering_contract", confidence=conf)
                report['ai_review']['blocked_reason'] = block_reason
                report['summary'] = (
                    f"AI second-opinion ({int(round(conf * 100))}% legitiem): {summary} "
                    f"Niet automatisch verlaagd ({block_reason}); jij beslist."
                )
            elif ai['verdict'] == 'verdacht':
                report['verdict'] = 'verdacht'
                escalate = conf >= 0.80
                review_trace.comparison("opinion_escalation", escalate, conf, 0.80)
                trace.transition("opinion_recommendation", "opinion_escalate" if escalate else "low_confidence",
                                 confidence=conf)
                if escalate:
                    report['ai_escalated'] = True
                report['summary'] = f"AI second-opinion ({int(round(conf * 100))}% verdacht): {summary}"
            else:
                trace.transition("opinion_recommendation",
                                 "low_confidence" if ai["verdict"] == "legitiem" else "opinion_undecided",
                                 confidence=conf)
                if ai["verdict"] == "legitiem":
                    telemetry.event("lowering", "blocked", 0, blocker="low_confidence",
                                    blocked_reasons=["low_confidence"], evidence_routes=["ai_lowering_unnecessary"])
                report['summary'] = f"AI second-opinion (onbeslist): {summary}"
        elif (isinstance(ai, dict) and ai.get('error')) or ai_error:
            trace.check("second_opinion", "error", "opinion_unavailable")
            err_code = str((ai or {}).get('error') or ai_error).strip()[:60] or 'unavailable'
            report['ai_review_error'] = err_code
            report['checks'].append(dict(source='AI second-opinion', error=err_code))
            report['summary'] = f"AI second-opinion tijdelijk niet beschikbaar ({err_code}); jij beslist."
        else:
            trace.check("second_opinion", "error", "opinion_unavailable" if ai is None else "opinion_invalid")
    else:
        blocker = ("hard_signal" if sig.get("hard") or sig.get("hard_hits") else
                   "young_domain" if report.get("rdap_young") else
                   "learned_spam" if learned_spam else "disabled")
        trace.check("second_opinion", "skipped", blocker or "shape_marker")
        telemetry.event("second_opinion", "skipped", 0, blocker=blocker)
    return report, None
