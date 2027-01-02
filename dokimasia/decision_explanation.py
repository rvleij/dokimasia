"""Presentation-only evidence shared by alerts, notices and the decision page."""
import json
import re

RAISE_TITLE = 'Regel tilde het oordeel op'
ASKS = {'personal_data': 'gegevens', 'payment': 'betaling', 'credentials': 'inloggen',
        'attachment_open': 'bijlage openen'}
SHAPE = re.compile(r'([^|]+)\|a([01])l([01])\|(?:txt|att)\|(in|rp)')
PRIOR = re.compile(r'([^,]+?) \(([0-9]+)x\)')
NEW_SHAPE = 'eerste keer deze vorm bij deze afzender'


def add_raise(signals, before, target, reasons, *, hits=None):
    """Record the cause at the floor transition, not by inspecting the hit list."""
    signals['raises'] = [*signals.get('raises', ()),
                         dict(before=before, floor=target, reasons=list(reasons),
                              hits=list(reasons if hits is None else hits))]


def _shape(value):
    match = SHAPE.fullmatch(value or '')
    if match:
        intent, attach, mailing_list, direction = match.groups()
        return (f'{intent}, {"met" if attach == "1" else "zonder"} bijlage, '
                f'{"met" if mailing_list == "1" else "zonder"} mailinglijstkenmerk, '
                f'{"antwoord" if direction == "rp" else "nieuw bericht"}')
    return ''


def deviation_delta(kind, msg_shape, intent, relation, hosts):
    prior = relation.get('shapes_top') or []
    previous = '; '.join(f'{n}× {_shape(s)}' for s, n in prior if _shape(s))
    if kind == 'nieuwe_vorm':
        details = [f'nu: {_shape(msg_shape)}'] if _shape(msg_shape) else []
        if previous:
            details.append(f'eerder: {previous}')
        if hosts:
            details.append('link in dit bericht naar ' + ', '.join(hosts))
        return ' — '.join(details)
    if kind == 'intentie_verschuiving':
        prior_intents = list(dict.fromkeys(m[1] for s, _ in prior if (m := SHAPE.fullmatch(s))))
        return ' — '.join(part for part in (f'nu: {intent}' if intent else '',
                           'eerder onder meer: ' + ', '.join(prior_intents) if prior_intents else '') if part)
    if kind == 'antwoordpatroon_gebroken':
        return ('in eerdere gesprekken werd altijd of juist nooit geantwoord; '
                'de relatiehistorie registreerde een gesprek dat daarvan afweek')
    return ''


def link_hosts(values):
    return list(dict.fromkeys(value for value in values if isinstance(value, str)
                and re.fullmatch(r'[A-Za-z0-9.-]{1,253}', value)))[:5]


def risk_snapshot(signals, asks, *, has_attachments=None, kind=None):
    auth = signals.get('auth') or {}
    auth_snap = {key: auth.get(key) for key in ('spf', 'dkim', 'dmarc')}
    for flag in ('dkim_aligned', 'local_submission', 'local_mta_injected'):
        if auth.get(flag) is True:
            auth_snap[flag] = True
    return dict(auth=auth_snap,
                spam_score=signals.get('spam_score'), asks_for=asks or {},
                has_attachments=has_attachments, kind=kind or signals.get('relation_kind'))


def _legacy_shape(evidence, model_verdict):
    """Only recover an unambiguous legacy shape-only lift. Old l0/l1 is List-Id, not URLs."""
    hits = evidence.get('hits') or []
    prior_prefix = 'vormen eerder van deze afzender: '
    if (model_verdict != 'safe' or evidence.get('floor') != 'review' or evidence.get('hard')
            or NEW_SHAPE not in hits or not all(h == NEW_SHAPE or h.startswith(
                ('bekend: ', 'bekend sinds ', prior_prefix)) for h in hits)):
        return [], []
    recorded = next((h.removeprefix(prior_prefix) for h in hits if h.startswith(prior_prefix)), '')
    prior = [(s.strip(), int(n)) for s, n in PRIOR.findall(recorded)]
    shape = (evidence.get('campaign_metadata') or {}).get('shape', '')
    match = re.fullmatch(r'v1:a([01]):l([01]):r([01])', shape)
    parts = [NEW_SHAPE]
    if match and prior and all((m := SHAPE.fullmatch(s)) and m[3] != match[2] for s, _ in prior):
        count = sum(n for _, n in prior)
        if match[2] == '1':
            parts.append(f'dit bericht heeft een mailinglijstkenmerk; de {count} eerdere vastgelegde berichten niet')
        else:
            parts.append(f'dit bericht heeft geen mailinglijstkenmerk; de {count} eerdere vastgelegde berichten wel')
    hosts = link_hosts(v.get('host') for v in evidence.get('virustotal') or [] if isinstance(v, dict))
    if hosts:
        parts.append('linkdomein gecontroleerd voor dit bericht: ' + ', '.join(hosts)
                     + ' (eerdere linkdomeinen niet vastgelegd)')
    return [' — '.join(parts)], [NEW_SHAPE]


def format_link_host_enrichment(entries, lang=None) -> list[str]:
    """Render bounded passive CNAME + corroborating host metadata as context-only lines."""
    if not isinstance(entries, list) or not entries:
        return []
    from . import i18n
    active = i18n.active_language(lang)
    out: list[str] = []
    for item in entries[:2]:
        if not isinstance(item, dict):
            continue
        host = str(item.get('host') or '').strip()
        if not host:
            continue
        bits: list[str] = []
        status = str(item.get('status') or '')
        term = str(item.get('terminal_host') or '').strip()
        esp_name = str(item.get('esp_name') or '').strip()
        esp_tracker = bool(item.get('esp_tracker'))
        if status == 'ok' and term:
            if esp_tracker and esp_name:
                t_lbl = (f'{esp_name}-tracker' if active == 'nl'
                         else (f'{esp_name}-Tracker' if active == 'de' else (f'traceur {esp_name}' if active == 'fr' else f'{esp_name} tracker')))
                bits.append(f'{host} CNAME → {term} ({t_lbl})')
            elif esp_tracker:
                t_lbl = 'ESP-tracker' if active in ('nl', 'de') else ('traceur ESP' if active == 'fr' else 'ESP tracker')
                bits.append(f'{host} CNAME → {term} ({t_lbl})')
            else:
                bits.append(f'{host} CNAME → {term}')
        elif status == 'none':
            no_c = ('geen CNAME' if active == 'nl'
                    else ('kein CNAME' if active == 'de' else ('aucun CNAME' if active == 'fr' else 'no CNAME')))
            bits.append(f'{host} ({no_c})')
        else:
            unav = ('DNS-CNAME niet beschikbaar' if active == 'nl'
                    else ('DNS-CNAME nicht verfügbar' if active == 'de' else ('CNAME DNS indisponible' if active == 'fr' else 'DNS CNAME unavailable')))
            bits.append(f'{host} ({unav})')
        reply_dom = str(item.get('reply_to_domain') or '').strip()
        if item.get('matches_reply_to') and reply_dom:
            if active == 'nl':
                bits.append(f'komt overeen met Reply-To-domein {reply_dom}')
            elif active == 'de':
                bits.append(f'stimmt mit Reply-To-Domain {reply_dom} überein')
            elif active == 'fr':
                bits.append(f'correspond au domaine Reply-To {reply_dom}')
            else:
                bits.append(f'matches Reply-To domain {reply_dom}')
        vt_summary = str(item.get('vt_summary') or '').strip()
        if vt_summary:
            bits.append(f'VirusTotal {vt_summary}')
        prior_in = item.get('prior_inbound')
        if isinstance(prior_in, int) and prior_in > 0:
            if active == 'nl':
                bits.append(f'{prior_in} eerdere mails van afzender')
            elif active == 'de':
                bits.append(f'{prior_in} frühere E-Mails dieses Absenders')
            elif active == 'fr':
                bits.append(f'{prior_in} messages antérieurs de cet expéditeur')
            else:
                bits.append(f'{prior_in} prior messages from sender')
        prefix = (
            'DNS-info (alleen context): ' if active == 'nl'
            else ('DNS-Info (nur Kontext): ' if active == 'de' else ('Informations DNS (contexte uniquement) : ' if active == 'fr' else 'DNS info (context only): '))
        )
        out.append(prefix + ' · '.join(bits))
    return out


def explain(evidence, model_verdict=None, category=None, model_reasons=''):
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except ValueError:
            evidence = None
    if not isinstance(evidence, dict) or not evidence:
        return [], [], ''
    risk = evidence.get('display_risk') or {}
    hits = evidence.get('hits') or []
    if 'raises' in evidence:
        events = evidence['raises'] or []
        raises = [reason for event in events for reason in event['reasons']]
        used = {hit for event in events for hit in event['hits']}
    else:
        raises, used = _legacy_shape(evidence, model_verdict)
    newsletter = (category in {'newsletter', 'marketing'}
                  or risk.get('kind') in {'nieuwsbrief', 'nieuwsbrief/marketing', 'marketing'}
                  or any(h.startswith('bekend sinds ') and h.endswith(' (nieuwsbrief)') for h in hits))
    context = []
    for hit in hits:
        if hit in used or hit.startswith('lijkt het meest op eerder contact van '):
            continue
        if hit.startswith('risicobijlage '):
            hit = 'Bijlage van een bestandstype dat extra controle vraagt'
        if newsletter and hit.startswith('bekend: '):
            hit = hit.split(', antwoordt ', 1)[0]
        if hit not in context:
            context.append(hit)
    counts = evidence.get('profile_relation') or {}
    if isinstance(counts, dict) and counts.get('version') == 'profile_relation_v1':
        from .baseline import counting_line
        context.append(counting_line(counts))
    auth = risk.get('auth') or {}
    score = risk.get('spam_score')
    # Older evidence didn't persist scanner/auth fields. Only cite a specific
    # historical model statement as such; don't promote it to verified headers.
    legacy_check = None if risk else re.fullmatch(
        r'SPF/DKIM/DMARC pass en Rspamd-score (-?\d+(?:\.\d+)?); geen phishing-symbool\.',
        (model_reasons or '').partition('\n')[0])
    from . import i18n
    from .i18n.localize import localize_signal_text
    lang = i18n.active_language()
    raises = [localize_signal_text(r, lang) for r in raises]
    context = [localize_signal_text(c, lang) for c in context]
    for line in format_link_host_enrichment(evidence.get('link_host_enrichment'), lang=lang):
        if line not in context:
            context.append(line)
    asks = risk.get('asks_for') or (evidence.get('model_contact') or {}).get('asks_for') or {}
    asks_map = i18n.catalog(lang).get('EXPLAIN_ASKS') or ASKS
    if lang == 'nl':
        missing, yes_w, no_w, by_model = 'niet vastgelegd', 'ja', 'nee', 'volgens model'
        prefix, score_lbl, req_lbl, att_lbl = 'Risicocheck', 'rspamd-score', 'verzoek volgens model', 'bijlage aanwezig'
    elif lang == 'de':
        missing, yes_w, no_w, by_model = 'nicht erfasst', 'ja', 'nein', 'laut Modell'
        prefix, score_lbl, req_lbl, att_lbl = 'Risikoprüfung', 'rspamd-Score', 'Anfrage laut Modell', 'Anhang vorhanden'
    elif lang == 'fr':
        missing, yes_w, no_w, by_model = 'non enregistré', 'oui', 'non', 'selon le modèle'
        prefix, score_lbl, req_lbl, att_lbl = 'Vérification des risques', 'score Rspamd', 'demande selon le modèle', 'pièce jointe présente'
    else:
        missing, yes_w, no_w, by_model = 'not recorded', 'yes', 'no', 'per model'
        prefix, score_lbl, req_lbl, att_lbl = 'Risk check', 'rspamd score', 'requested per model', 'attachment present'
    checks = '/'.join(auth.get(k) or missing for k in ('spf', 'dkim', 'dmarc'))
    if legacy_check:
        checks, score = f'pass/pass/pass ({by_model})', f'{legacy_check[1]} ({by_model})'
    requests = ', '.join(f'{label}: {yes_w if asks[key] else no_w}' if isinstance(asks.get(key), bool)
                         else f'{label}: {missing}' for key, label in asks_map.items())
    attachment = risk.get('has_attachments')
    return raises, context, (f'{prefix} — SPF/DKIM/DMARC: {checks}; '
            f'{score_lbl}: {score if score is not None else missing}; {req_lbl}: {requests}; '
            f'{att_lbl}: {yes_w if attachment else no_w if attachment is False else missing}.')


def text_sections(evidence, model_verdict=None, category=None, *, context=True, model_reasons=''):
    from . import i18n
    raises, observations, risk = explain(evidence, model_verdict, category, model_reasons)
    lines = []
    if raises:
        lines.append('⚖️ ' + i18n.t('explain.raise_title') + ':\n' + '\n'.join(f'• {r}' for r in raises))
    if risk:
        lines.append(risk)
    if context and observations:
        ctx_lbl = {'de': 'Kontext', 'fr': 'Contexte'}.get(i18n.active_language(), 'Context')
        lines.append(f'{ctx_lbl}:\n' + '\n'.join(f'• {r}' for r in observations))
    return lines
