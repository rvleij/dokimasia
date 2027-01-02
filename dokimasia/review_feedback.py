"""Shared, versioned contract for an incident review and its next-message reader."""
import hashlib
import hmac
import json
import re
from urllib.parse import urlsplit

LEGACY_V1 = 'legacy_v1'
REVIEW_V2 = 'review_v2'
REVIEW_V3 = 'review_v3'
REVIEW_V4 = 'review_v4'
ACTIVE_ANSWER_CONTRACT = REVIEW_V3

CHOICES = {
    'review_spam': 'Dit is spam',
    'review_valid': 'Dit is een legitieme mail',
    'review_self': 'Doe niets, ik handel het zelf af',
}
CONTEXTUAL_VALID_CHOICES = frozenset({
    'review_valid_anchor',
    'review_valid_link_host',
    'review_valid_sister_domain',
})
# A contract describes meaning, not ordering, wording, or the pattern format.
# Legacy kinds differ (notably 'trust'); only the receipt renderer decodes them.
CONTRACTS = {
    LEGACY_V1: {
        'mail': {'trust': 'Vertrouw afzender', 'hold': 'Vasthouden',
                 'investigate': 'Start onderzoek', 'dismiss': 'Laat maar', 'junk': 'Naar Junk',
                 'flag_real': 'Dit is echt', 'flag_spam': 'Vlag en blokkeer',
                 'flag_unneeded': 'Dit was onterecht'},
        'research': {'verdict_spam': 'Dit is spam', 'trust': 'Dit is echt',
                     'discuss': 'Vraag toelichting'},
    },
    REVIEW_V2: {'review_spam': 'learn_spam_if_eligible',
                'review_valid_no_learn': 'no_learning',
                'review_valid_learn': 'learn_isolated_form'},
    REVIEW_V3: {'review_spam': 'spam', 'review_valid': 'legitimate',
                'review_valid_anchor': 'legitimate_anchor',
                'review_valid_link_host': 'legitimate_link_host',
                'review_valid_sister_domain': 'legitimate_sister_domain',
                'review_self': 'self'},
    REVIEW_V4: {'review_spam': 'spam_to_junk', 'review_valid': 'legitimate',
                'review_valid_anchor': 'legitimate_anchor',
                'review_valid_link_host': 'legitimate_link_host',
                'review_valid_sister_domain': 'legitimate_sister_domain',
                'review_self': 'self'},
}
LEARNED_CHOICES = {(REVIEW_V2, 'review_spam'): 'review_spam',
                   (REVIEW_V2, 'review_valid_learn'): 'review_valid_learn',
                   (REVIEW_V3, 'review_spam'): 'review_spam',
                   (REVIEW_V3, 'review_valid'): 'review_valid_learn'}
V4_LEARNED_CHOICES = {**LEARNED_CHOICES, (REVIEW_V4, 'review_spam'): 'review_spam',
                     (REVIEW_V4, 'review_valid'): 'review_valid_learn'}
LATEST_RULE = '''SELECT r.decision_id,r.answer_contract,r.choice,r.label,r.comparison
    FROM decision_review_result r
    WHERE r.mailbox=%s AND r.sender=%s AND r.profile_v=%s AND r.pattern_key=%s
      AND r.outcome='learned' AND (r.answer_contract,r.choice) IN %s
      AND NOT EXISTS (SELECT FROM contact WHERE mailbox=r.mailbox AND addr=r.sender AND kind_source='human')
    ORDER BY r.decided_at DESC,r.decision_id DESC LIMIT 1'''
LATEST_RULE_V4 = LATEST_RULE.replace('    ORDER BY', '''      AND (r.answer_contract<>'review_v4' OR r.choice<>'review_spam' OR EXISTS (
          SELECT FROM profile_manual_portal m WHERE (m.mailbox,m.decision_id)=(r.mailbox,r.decision_id)
           AND m.effective_action='spam_to_junk' AND m.status='succeeded'
           AND NOT EXISTS (SELECT FROM profile_manual_portal x WHERE x.mailbox=m.mailbox
                AND x.original_action_id=m.action_id AND x.status='succeeded')))
    ORDER BY''')
VERSION = 1
NO_MAIL_EFFECT = ('Deze mail en de bestaande vlag blijven ongewijzigd. '
                  'Geen blokkade, geen Junk-verplaatsing en geen rspamd-training.')
SPAM_MOVE = ('Dokimasia slaat je spam-oordeel op en zet de verplaatsing naar Junk in de wachtrij. '
             'Verplaats naar Junk en gebruik als anti-spam learning-materiaal. '
             'Na een geslaagde verplaatsing blokkeert Dokimasia deze afzender alleen voor deze mailbox. '
             'Dit geldt ook bij phishing. Terugzetten haalt de eerdere spamtraining niet weg.')
RESTORE_LABEL = 'Dit was geen spam — terug naar INBOX'
RESTORE_TEXT = ('Dokimasia zet deze mail terug van Junk naar INBOX en trekt het spam-signaal van deze keuze in. '
                'Alleen de door deze keuze veroorzaakte afzenderblokkade vervalt, tenzij er een andere reden is '
                'om de afzender geblokkeerd te houden. De mailserver meldt de terugzetting als gewenst (ham). '
                'Dit maakt de eerdere spamtraining niet ongedaan.')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(',', ':')).encode()).hexdigest()


def _comparison(profile):
    return {k: v for k, v in profile.items() if k not in {'pattern_key', 'version', 'isolated'}}


def rule_params(mailbox, sender, profile, *, v4=False):
    return mailbox, sender, profile['version'], profile['pattern_key'], tuple(V4_LEARNED_CHOICES if v4 else LEARNED_CHOICES)


def preview(d, source, *, allow_learning=True):
    """All rendered text and persisted effects are derived from this snapshot."""
    from . import i18n

    lang = i18n.active_language()
    source = source or {}
    profile = source.get('profile') or {}
    sender = d.get('sender')
    reason = ''
    if source.get('protected'):
        reason = 'protected_contact'
    elif not valid_profile(profile) or not re.fullmatch(r'[^@\s<>]+@[^@\s<>]+', sender or ''):
        reason = 'profile_missing'
    elif profile['veto'] or source.get('veto') in ('hard_or_covered_signal', 'risk_veto'):
        reason = 'hard_veto'
    if lang == 'nl':
        explanations = {
            'protected_contact': 'de afzender heeft een beschermd, handmatig contactlabel',
            'profile_missing': 'de berichtvorm is niet betrouwbaar genoeg vastgelegd',
            'hard_veto': 'deze mail heeft een hard waarschuwingssignaal',
            'not_isolated': '‘nieuwe berichtvorm’ was niet de enige zachte waarschuwing',
        }
    elif lang == 'de':
        explanations = {
            'protected_contact': 'der Absender hat ein geschütztes, manuelles Kontaktlabel',
            'profile_missing': 'das Nachrichtenformat wurde nicht zuverlässig genug erfasst',
            'hard_veto': 'diese E-Mail hat ein hartes Warnsignal',
            'not_isolated': '„neues Nachrichtenformat“ war nicht die einzige weiche Warnung',
        }
    elif lang == 'fr':
        explanations = {
            'protected_contact': 'l’expéditeur possède un libellé de contact manuel protégé',
            'profile_missing': 'la structure du message n’a pas été enregistrée avec suffisamment de fiabilité',
            'hard_veto': 'ce message présente un signal d’alerte fort',
            'not_isolated': 'le nouveau format du message n’était pas le seul signal d’alerte faible',
        }
    else:
        explanations = {
            'protected_contact': 'the sender has a protected manual contact label',
            'profile_missing': 'the message shape was not captured reliably enough',
            'hard_veto': 'this email carries a hard warning signal',
            'not_isolated': '“new message shape” was not the only soft warning',
        }
    loc_choices = i18n.catalog(lang).get('REVIEW_CHOICES') or CHOICES
    valid_mail_effect = i18n.t('review.valid_effect', lang=lang)
    no_mail_effect = i18n.t('review.no_mail_effect', lang=lang)
    effects = {}
    for choice in CHOICES:
        label = loc_choices.get(choice, CHOICES[choice])
        why = reason
        if choice == 'review_self':
            outcome, why = 'no_learning', ''
            text = i18n.t('review.self_text', lang=lang)
            tail = no_mail_effect
        else:
            spam = choice == 'review_spam'
            if lang == 'nl':
                verdict = 'Spam-oordeel opslaan' if spam else 'Oordeel “legitiem” opslaan'
            elif lang == 'de':
                verdict = 'Spam-Urteil speichern' if spam else 'Urteil „legitim“ speichern'
            elif lang == 'fr':
                verdict = 'Enregistrer le verdict « indésirable »' if spam else 'Enregistrer le verdict « légitime »'
            else:
                verdict = 'Save spam verdict' if spam else 'Save “legitimate” verdict'
            if not why and not spam and not profile['isolated']:
                why = 'not_isolated'
            if not why and not allow_learning:
                why = 'profile_missing'
            if why:
                outcome = 'not_eligible'
                if lang == 'nl':
                    who = f' van {sender}' if sender else ''
                    text = (f'{verdict} voor deze mail{who}. Geen patroon onthouden: {explanations[why]}. '
                            'Dokimasia beoordeelt de volgende mail opnieuw volgens de bestaande regels; '
                            'eerdere leerregels worden niet gewijzigd.')
                elif lang == 'de':
                    who = f' von {sender}' if sender else ''
                    text = (f'{verdict} für diese E-Mail{who}. Kein Muster gespeichert: {explanations[why]}. '
                            'Dokimasia prüft die nächste E-Mail erneut nach den bestehenden Regeln; '
                            'bisherige Lernregeln bleiben unverändert.')
                elif lang == 'fr':
                    who = f' de {sender}' if sender else ''
                    text = (f'{verdict} pour ce message{who}. Aucun modèle mémorisé : {explanations[why]}. '
                            'Dokimasia évaluera le prochain message selon les règles existantes ; '
                            'les règles apprises précédemment restent inchangées.')
                else:
                    who = f' from {sender}' if sender else ''
                    text = (f'{verdict} for this email{who}. No pattern remembered: {explanations[why]}. '
                            'Dokimasia will evaluate the next email using existing rules; '
                            'previous learned rules remain unchanged.')
            else:
                outcome = 'learned'
                label += i18n.t('review.remember_suffix', lang=lang)
                if lang == 'nl':
                    text = f'{verdict}. Onthoudt dit exacte berichtpatroon van {sender} in {d["mailbox"]}. '
                    if spam:
                        text += ('Een volgende exacte match gaat in verplaatsmodus naar AI Quarantine, tenzij er nieuwe '
                                 'of harde signalen zijn. Een wijziging naar een veilig AI-oordeel alleen verbreekt de match niet.')
                    else:
                        text += ('Alleen de zachte waarschuwing “nieuwe berichtvorm” vervalt bij dezelfde vorm zonder '
                                 'nieuwe signalen. Andere waarschuwingen blijven meetellen.')
                    text += (f' Patroon: deze onderwerpsoort en berichtvorm, met {len(profile["links"])} '
                             'vaste linkbestemming(en) en dezelfde Reply-To- en authenticatiekenmerken.')
                    if prior := d.get('prior_rule'):
                        p_lbl = localize_choice_label(prior["label"], lang=lang)
                        text += (' Vervangt de eerdere leerregel voor deze onderwerpsoort van deze afzender '
                                 f'({p_lbl}).')
                elif lang == 'de':
                    text = f'{verdict}. Merkt sich dieses exakte Nachrichtenmuster von {sender} in {d["mailbox"]}. '
                    if spam:
                        text += ('Eine nächste exakte Übereinstimmung wird im Verschiebemodus nach AI Quarantine verschoben, '
                                 'sofern keine neuen oder harten Signale auftreten.')
                    else:
                        text += ('Nur die weiche Warnung „neues Nachrichtenformat“ entfällt bei identischem Format ohne '
                                 'neue Signale. Andere Warnungen bleiben aktiv.')
                    text += (f' Muster: gleicher Betrefftyp und Nachrichtenform mit {len(profile["links"])} '
                             'festen Linkzielen sowie identischen Reply-To- und Authentifizierungsmerkmalen.')
                    if prior := d.get('prior_rule'):
                        p_lbl = localize_choice_label(prior["label"], lang=lang)
                        text += f' Ersetzt die vorherige Lernregel für diesen Absender ({p_lbl}).'
                elif lang == 'fr':
                    text = f'{verdict}. Mémorise ce modèle exact de message de {sender} dans {d["mailbox"]}. '
                    if spam:
                        text += ('La prochaine correspondance exacte sera déplacée vers AI Quarantine en mode déplacement, '
                                 'sauf en présence de signaux nouveaux ou forts. Un verdict IA sûr ne suffit pas à annuler la correspondance.')
                    else:
                        text += ('Seul le signal faible « nouveau format de message » est écarté pour le même format '
                                 'sans nouveaux signaux. Les autres avertissements restent applicables.')
                    text += (f' Modèle : même type d’objet et même format de message, avec {len(profile["links"])} '
                             'destination(s) de lien fixe(s) et les mêmes caractéristiques Reply-To et d’authentification.')
                    if prior := d.get('prior_rule'):
                        p_lbl = localize_choice_label(prior["label"], lang=lang)
                        text += f' Remplace la règle apprise précédemment pour ce type d’objet de cet expéditeur ({p_lbl}).'
                else:
                    text = f'{verdict}. Remembers this exact message pattern from {sender} in {d["mailbox"]}. '
                    if spam:
                        text += ('The next exact match moves to AI Quarantine in move mode unless new or hard signals appear. '
                                 'A safe AI verdict alone does not break the match.')
                    else:
                        text += ('Only the soft “new message shape” warning is waived for the same shape without new signals. '
                                 'Other warnings still apply.')
                    text += (f' Pattern: this subject kind and message shape, with {len(profile["links"])} '
                             'fixed link destination(s) and the same Reply-To and authentication traits.')
                    if prior := d.get('prior_rule'):
                        p_lbl = localize_choice_label(prior["label"], lang=lang)
                        text += f' Replaces the previous learned rule for this subject kind from this sender ({p_lbl}).'
            tail = no_mail_effect if spam else valid_mail_effect
        effects[choice] = dict(label=label, outcome=outcome, reason=why, text=text + ' ' + tail)
        if choice == 'review_valid' and d.get('answer_contract') in (REVIEW_V3, REVIEW_V4):
            cand = d.get('anchor_candidate')
            if isinstance(cand, dict) and cand.get('iban') and sender:
                from . import bills
                iban_fmt = bills.format_iban(cand['iban'])
                sibling_from = str(cand.get('sibling_verified_from') or '').strip()
                if sibling_from:
                    a_label = i18n.t(
                        'review.anchor.sibling_label',
                        lang=lang,
                        iban=iban_fmt,
                        sibling_sender=sibling_from,
                        sender=sender,
                    )
                    a_text = i18n.t(
                        'review.anchor.sibling_text',
                        lang=lang,
                        iban=iban_fmt,
                        sibling_sender=sibling_from,
                        sender=sender,
                        mailbox=d['mailbox'],
                    )
                else:
                    a_label = i18n.t('review.anchor.label', lang=lang, iban=iban_fmt)
                    a_text = i18n.t('review.anchor.text', lang=lang, iban=iban_fmt, sender=sender, mailbox=d['mailbox'])
                effects['review_valid_anchor'] = dict(
                    label=a_label,
                    outcome='no_learning',
                    reason='',
                    text=a_text + ' ' + valid_mail_effect,
                )
            lh_cand = d.get('link_host_candidate')
            if isinstance(lh_cand, dict) and lh_cand.get('sender_domain') and lh_cand.get('href_host') and sender:
                lh_label = i18n.t(
                    'review.link_host.label',
                    lang=lang,
                    href_host=lh_cand['href_host'],
                    sender_domain=lh_cand['sender_domain'],
                )
                lh_text = i18n.t(
                    'review.link_host.text',
                    lang=lang,
                    href_host=lh_cand['href_host'],
                    sender_domain=lh_cand['sender_domain'],
                    mailbox=d['mailbox'],
                )
                effects['review_valid_link_host'] = dict(
                    label=lh_label,
                    outcome='no_learning',
                    reason='',
                    text=lh_text + ' ' + valid_mail_effect,
                )
            sd_cand = d.get('sister_domain_candidate')
            if isinstance(sd_cand, dict) and sd_cand.get('sender_domain') and sd_cand.get('related_domain') and sender:
                sd_label = i18n.t(
                    'review.sister_domain.label',
                    lang=lang,
                    sender_domain=sd_cand['sender_domain'],
                    related_domain=sd_cand['related_domain'],
                )
                sd_text = i18n.t(
                    'review.sister_domain.text',
                    lang=lang,
                    sender_domain=sd_cand['sender_domain'],
                    related_domain=sd_cand['related_domain'],
                    mailbox=d['mailbox'],
                )
                effects['review_valid_sister_domain'] = dict(
                    label=sd_label,
                    outcome='no_learning',
                    reason='',
                    text=sd_text + ' ' + valid_mail_effect,
                )
    if d.get('answer_contract') == REVIEW_V4:
        target = d.get('manual_source')
        if not target:
            effects.pop('review_spam')
        else:
            effect = effects['review_spam']
            text = i18n.t('review.spam_move', lang=lang)
            if target['labelled']:
                text += ' ' + i18n.t('review.replace_sender_label', lang=lang)
            if effect['outcome'] == 'learned':
                text += ' ' + i18n.t('review.learn_after_execution', lang=lang)
            else:
                reason_text = explanations[effect['reason']]
                if lang == 'nl':
                    text += f' Dokimasia onthoudt geen patroon: {reason_text}. De Junk-verplaatsing en spamtraining veranderen niet.'
                elif lang == 'de':
                    text += f' Dokimasia merkt sich kein Muster: {reason_text}. Das Verschieben in Junk und Spam-Training bleiben unverändert.'
                elif lang == 'fr':
                    text += f' Dokimasia ne mémorise aucun modèle : {reason_text}. Le déplacement vers les indésirables et l’apprentissage restent inchangés.'
                else:
                    text += f' Dokimasia does not remember a pattern: {reason_text}. The Junk move and spam training remain unchanged.'
            effect.update(label=loc_choices.get('review_spam', CHOICES['review_spam']), text=text)
    return effects


def basis(key, d, action, *, actor=None):
    if action == 'restore_inbox':
        original = d['manual_actions']['spam_to_junk']
        data = digest([REVIEW_V4, d['id'], d['mailbox'], d['source_version'], d['effect_ref'], action,
                       original['action_id'], str(original['recorded_at']), original['proof'], original['cohort'],
                       d['choices'][action], actor])
        return hmac.new(key, b'dokimasia:restore-basis-v1\0' + data.encode(), hashlib.sha256).hexdigest()
    fields = [d['answer_contract'], d['id'], d['mailbox'], d['source_version'], d['source_digest'],
                   d['deadline'].isoformat(), d.get('basis_reports'), d.get('review_profile'),
                   action, d['choices'][action], d.get('prior_rule') if d['choices'][action]['outcome']=='learned' else None]
    if d['answer_contract'] == REVIEW_V4:
        fields.append(actor)
    data = digest(fields)
    return hmac.new(key, b'dokimasia:review-basis-v2\0' + data.encode(), hashlib.sha256).hexdigest()


def localize_choice_label(label: str, *, lang: str | None = None, choice: str | None = None) -> str:
    """Translate persisted Dutch review choice labels (including legacy/learned suffix) at display time."""
    if not label:
        return label
    from . import i18n
    active = i18n.active_language(lang)
    if active == 'nl':
        return label
    nl_suffix = ' — onthoud dit patroon'
    has_remember = label.endswith(nl_suffix)
    base = label[:-len(nl_suffix)] if has_remember else label
    translated = None
    for ch_key, nl_val in CHOICES.items():
        if base == nl_val:
            translated = str(i18n.lookup('REVIEW_CHOICES', ch_key, base, lang=active))
            break
    if translated is None and choice in CHOICES and base == CHOICES[choice]:
        translated = str(i18n.lookup('REVIEW_CHOICES', choice, base, lang=active))
    if translated is None:
        nl_legacy = CONTRACTS[LEGACY_V1]
        loc_legacy = i18n.catalog(active).get('REVIEW_LEGACY_LABELS') or {}
        for kind in ('mail', 'research'):
            for ch_key, nl_val in nl_legacy.get(kind, {}).items():
                if base == nl_val:
                    translated = str((loc_legacy.get(kind) or {}).get(ch_key) or base)
                    break
            if translated is not None:
                break
    out = translated if translated is not None else base
    if has_remember:
        out += i18n.t('review.remember_suffix', lang=active)
    return out


def receipt_label(d):
    from . import i18n
    active = i18n.active_language()
    receipt = d.get('review_receipt')
    choice = d.get('choice')
    if receipt is not None:
        meanings = CONTRACTS.get(receipt['answer_contract'], {})
        if receipt['answer_contract'] != LEGACY_V1 and choice in meanings:
            return localize_choice_label(receipt['label'], lang=active, choice=choice)
        return None
    loc_legacy = i18n.catalog(active).get('REVIEW_LEGACY_LABELS') or {}
    if d['kind'] == 'mail' and choice == 'flag_spam' and (d.get('effect') or {}).get('action') == 'junk':
        return (loc_legacy.get('mail') or {}).get('junk') or CONTRACTS[LEGACY_V1]['mail']['junk']
    return (loc_legacy.get(d['kind']) or {}).get(choice) or CONTRACTS[LEGACY_V1].get(d['kind'], {}).get(choice)


def receipt_is_self(d):
    receipt = d.get('review_receipt') or {}
    contract = receipt.get('answer_contract')
    return contract in (REVIEW_V3, REVIEW_V4) and CONTRACTS[contract].get(d.get('choice')) == 'self'


def valid_profile(p):
    return (type(p) is dict and type(p.get('version')) is int and p['version'] == VERSION and
            type(p.get('pattern_key')) is str and len(p['pattern_key']) == 64 and
            type(p.get('isolated')) is bool and valid_comparison(_comparison(p)))


def valid_comparison(p):
    return (type(p) is dict and set(p) == {'shape', 'coarse', 'reply', 'auth', 'links', 'attachment',
                                         'payment', 'asks', 'model', 'category', 'codes', 'veto'}
            and all(type(p[k]) is str for k in ('shape', 'coarse', 'reply', 'model', 'category'))
            and all(type(p[k]) is bool for k in ('attachment', 'payment', 'veto'))
            and all(type(p[k]) is list and all(type(x) is str for x in p[k])
                    for k in ('auth', 'links', 'asks', 'codes')) and len(p['auth']) == 3)


def relation_to(rule, profile):
    """Only positively observed changes (not absent evidence) can add a floor."""
    if not rule or not valid_profile(profile) or not valid_comparison(rule['comparison']):
        return None, []
    before, now = rule['comparison'], _comparison(profile)
    if not now['veto'] and (now == before or (rule['choice'] == 'review_spam'
            and dict(now, model=before['model']) == before and now['model'] == 'safe')):
        return rule['choice'], []
    if rule['choice'] != 'review_valid_learn':
        return None, []
    from . import i18n
    changes = []
    for field, ind_key, default_nl in (
        ('links', 'links', 'linkbestemming'),
        ('asks', 'asks', 'verzoeksignaal'),
        ('codes', 'codes', 'dreigingscode'),
    ):
        if set(now[field]) - set(before[field]):
            changes.append(str(i18n.lookup('REVIEW_INDICATORS', ind_key, default_nl)))
    if now['reply'] != before['reply'] and now['reply']:
        changes.append(str(i18n.lookup('REVIEW_INDICATORS', 'Reply-To', 'Reply-To')))
    if any(a == 'pass' and b != 'pass' for a, b in zip(before['auth'], now['auth'])):
        changes.append(str(i18n.lookup('REVIEW_INDICATORS', 'auth', 'authenticatieverlies')))
    if now['model'] != 'safe' and before['model'] == 'safe':
        changes.append(str(i18n.lookup('REVIEW_INDICATORS', 'model', 'modelrisico')))
    if now['attachment'] and not before['attachment']:
        changes.append(str(i18n.lookup('REVIEW_INDICATORS', 'attachment', 'bijlage')))
    if now['payment'] and not before['payment']:
        changes.append(str(i18n.lookup('REVIEW_INDICATORS', 'payment', 'betaalsignaal')))
    return None, changes


def profile_for(msg, facts, sig, verdict, payment, attachments, vt, authserv, max_links):
    """Hash direct destinations and addresses; never store URLs or mail content."""
    from . import baseline, bills, campaign_metadata, escalation, features, signals

    def address(field, absent=False):
        values = msg.get_all(field, [])
        if not values and absent:
            return ''
        if len(values) != 1 or getattr(values[0], 'defects', ()):
            return None
        pairs = features._addr_list(values[0])
        return pairs[0][1] if len(pairs) == 1 and '@' in pairs[0][1] else None

    sender = address('From')
    reply = address('Reply-To', absent=True)
    subject = escalation.subject_class(str(msg.get('Subject') or ''))
    if not sender or sender != facts['from_addr'] or reply is None or not subject:
        return None
    edge = features.trusted_auth_results(msg, authserv)
    if edge.duplicate_stamp or edge.duplicate_result:
        return None
    auth = [edge.spf, edge.dkim, edge.dmarc]
    coverage = signals.shape_link_evidence(msg, vt, include_destinations=True)
    if coverage['redirects'] or coverage['incomplete'] or msg.defects:
        return None
    # HTML must be fully covered by the hardened rule scanner. It deduplicates
    # hrefs and can miss a second, divergent label or an unquoted attribute.
    scanned = {item['href'] for item in features.extract_links(msg, max_links)}
    html = coverage['html_hrefs']
    if len(html) != len(set(html)) or set(html) != scanned:
        return None
    links = set()
    punycode = False
    for href in coverage['hrefs']:
        try:
            url = urlsplit(href)
            host = signals.ascii_host(url.hostname)
            if url.scheme not in ('http', 'https') or not host or url.username is not None:
                return None
            if signals.registrable_domain(host) in signals.SHORTENERS:
                return None
            punycode |= any(x.startswith('xn--') for x in host.split('.'))
            links.add(digest([url.scheme, host, url.port or (443 if url.scheme == 'https' else 80), url.path or '/']))
        except (ValueError, UnicodeError):
            return None
    if not verdict.shape_requests_complete:
        return None
    shape, _ = baseline.live_shape(msg, sender, facts['registrable_domain'])
    codes = set()
    # Fixed code and severity, not the display text, exact scanner score, or subject.
    for hit in (*sig.get('hits', ()), *sig.get('covered', ()), *sig.get('hard_hits', ())):
        for pattern, code in (
            ('rspamd-score ', 'scanner:review'), ('lijken-op-domein ', 'lookalike:hard'),
            ('punycode-host ', 'idn:hard'), ('linktekst ', 'link-text:hard'),
            ('IBAN-afwijking:', 'payment:review'), ('risicobijlage ', 'attachment:review'),
            ('virustotal: ', 'reputation:hard'), ('Reply-To op vrije mail', 'reply-domain:review'),
            ('claimt een eigen adres', 'own-address:hard'), ('dmarc=fail', 'dmarc:hard'),
            (signals.DEV_TEXTS['intentie_verschuiving'], 'intent:review'), ('antwoordpatroon', 'conversation:review'),
            ('displaynaam noemt een merk', 'brand:review'), ('vrije mail (', 'brand:review'),
            ('correspondent volume:', 'volume:review'), ('geblokkeerd (kaart)', 'contact:review'),
        ):
            if pattern in hit and not (pattern == 'linktekst ' and '(normaal)' in hit):
                codes.add(code)
    if punycode or any(p.startswith('xn--') for p in facts['from_domain'].split('.')):
        codes.add('idn:hard')
    veto = bool(sig.get('hard') or sig.get('hard_hits') or auth[2] == 'fail'
                or any(c.endswith(':hard') for c in codes))
    return dict(version=VERSION, pattern_key=digest([VERSION, subject]), isolated=False,
                shape=shape or '', coarse=campaign_metadata.coarse_shape(msg), reply=digest(reply) if reply else '',
                auth=auth, links=sorted(links), attachment=bool(attachments),
                payment=bills.is_payment_context(verdict, payment),
                asks=sorted(k for k in signals.SHAPE_REQUESTS if verdict.asks_for.get(k) is True),
                model=verdict.verdict, category=verdict.category, codes=sorted(codes), veto=veto)
