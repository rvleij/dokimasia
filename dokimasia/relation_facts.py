"""Rank-2 harvest facts and run ledger. No network or message-body inputs."""
from datetime import timedelta
from hashlib import sha256
import json
import re

from psycopg2.extras import Json

from . import taxonomy

PILOT = ''
DEFINITION = 'relation-copy-v2'
WINDOW = timedelta(days=90)
FOLLOW = timedelta(days=7)
FRESH = timedelta(hours=2)
MID = re.compile(r'<[^<>\s@]+@[^<>\s@]+>\Z')
PREFIX = re.compile(r'^\s*(?:(?:re|fw|fwd|aw|antw|sv|tr|rép|réf)\s*(?:\[\d+\])?\s*:\s*)+', re.I)
WORDS = re.compile(r'[^\W\d_]+', re.UNICODE)
# Only generic single tokens reach a connector. Strip probable addresses, URLs and
# dotted names before tokenizing, rather than extracting words from their components.
# Curated zero-PII multilingual vocabulary (EN + NL + DE + FR) covering all 15 canonical intents.
ALLOW = frozenset((
    # Billing & payments
    'invoice', 'factuur', 'rechnung', 'payment', 'betaling', 'zahlung',
    'receipt', 'kwitantie', 'quittung', 'refund', 'credit', 'statement',
    'overzicht', 'abrechnung', 'reminder', 'herinnering', 'mahnung',
    'quote', 'offerte', 'angebot', 'subscription', 'abonnement',
    # Orders & shipping
    'order', 'bestelling', 'bestellung', 'delivery', 'levering', 'lieferung',
    'package', 'pakket', 'paket', 'shipment', 'shipping', 'verzending',
    'versand', 'tracking', 'return', 'retour', 'retoure',
    # Scheduling & appointments
    'appointment', 'afspraak', 'termin', 'meeting', 'vergadering',
    'invitation', 'invite', 'uitnodiging', 'einladung', 'confirmation',
    'bevestiging', 'bestätigung', 'cancellation', 'annulering', 'stornierung',
    'booking', 'reservation', 'reservering', 'reservierung', 'schedule',
    'rooster', 'ticket',
    # Insurance, government, health, education, work, housing, clubs
    'policy', 'polis', 'insurance', 'verzekering', 'versicherung', 'claim',
    'tax', 'belasting', 'steuer', 'declaration', 'aangifte',
    'result', 'uitslag', 'resultaat', 'ergebnis', 'report', 'rapport', 'bericht',
    'school', 'schule', 'course', 'exam', 'grade',
    'vacancy', 'vacature', 'application', 'sollicitatie', 'bewerbung',
    'interview', 'contract', 'vertrag', 'salary', 'salaris', 'gehalt', 'payslip',
    'membership', 'lidmaatschap', 'mitgliedschaft', 'association', 'vereniging',
    'verein', 'club', 'board', 'agenda', 'minutes', 'notulen',
    'maintenance', 'onderhoud', 'rent', 'huur', 'miete', 'service',
    'utilities', 'nebenkosten',
    'doctor', 'huisarts', 'arzt', 'clinic', 'kliniek', 'klinik',
    'hospital', 'ziekenhuis', 'krankenhaus', 'pharmacy', 'apotheek', 'apotheke',
    'prescription', 'recept', 'rezept', 'patient', 'health', 'zorg', 'gesundheit',
    # Notifications & newsletters
    'notification', 'melding', 'benachrichtigung', 'alert', 'security',
    'beveiliging', 'sicherheit', 'login', 'verification', 'verify',
    'update', 'message', 'newsletter', 'nieuwsbrief', 'nieuws', 'news',
    'digest', 'promo', 'offer', 'aanbieding', 'sale', 'discount', 'korting',
    'rabatt',
    # French generic subject terms (no names or addresses)
    'facture', 'paiement', 'quittance', 'remboursement', 'relance', 'devis',
    'commande', 'livraison', 'colis', 'expédition', 'réservation', 'annulation',
    'assurance', 'échéance', 'impôt', 'imposition', 'déclaration', 'revenus',
    'résultat', 'école', 'inscription', 'bulletin', 'candidature', 'emploi',
    'recrutement', 'salaire', 'adhésion', 'cotisation', 'loyer', 'entretien',
    'médecin', 'hôpital', 'pharmacie', 'ordonnance', 'santé', 'soins',
    'sécurité', 'connexion', 'vérification', 'actualités', 'réduction',
))


def normalise(subject):
    return ' '.join(WORDS.findall(PREFIX.sub('', str(subject or '')).lower())[:6])


def digest(value):
    return sha256(value.encode('utf-8', 'surrogateescape')).hexdigest()


def mid(value):
    return digest(value)[:32] if MID.fullmatch(value) else None


def header_form(subject, addr, domain, content_type, is_list, reply, direction):
    key = normalise(subject)
    features = dict(terms=sorted(set(normalise(' '.join(
        t for t in str(subject or '').split() if not re.search(r'[@./\\]', t))).split()) & ALLOW),
        attach='multipart/mixed' in str(content_type).lower(),
        listed=bool(is_list), reply=bool(reply))
    hit = taxonomy.rule_intent(dict(subj_key=key, from_local=addr.partition('@')[0],
        from_dom=domain, has_attach=features['attach'], is_list=features['listed'],
        is_reply=features['reply'], direction=direction))
    return features, hit


def form(intent, features):
    return taxonomy.shape(taxonomy.assert_intent(intent), features['attach'], features['listed'], features['reply'])


def fact(mailbox, source, header, message, entry):
    stamp = entry.get('copy_at')
    sender = header['from_addr']
    targets = header['to']
    features, hit = header_form(header['subject'], sender, message['from_dom'],
        header['content_type'], header['list_id'], header['reply_present'] or header['references_present'],
        'o' if source=='sent' else message['direction'])
    identity = mid(header['message_id']) if header['mid_unique'] else None
    useful = bool(identity and sender and header['from_unique'] and header['parse_ok'] and entry['headers'])
    peer = (sender if sender != mailbox else None) if source == 'inbox' else (
        targets[0] if sender == mailbox and len(targets) == 1 and targets[0] != mailbox else None)
    excluded = source == 'other' or (source == 'sent' and
        bool((entry.get('flags') or set()) & {b'\\draft', b'\\deleted'}))
    failure = ('niet_in_meetbereik' if excluded else 'onbruikbaar' if not useful or stamp is None
               or (source=='sent' and entry.get('flags') is None)
               else None)
    one = (useful and len(targets) == 1 and header['one_to'] and not header['extra_recipients']
           and not message['recip_skipped'] and not header['thread_excluded'] and
           (source != 'inbox' or targets == [mailbox]))
    parent = header['exact_parent'] if one else None
    root = one and not header['reply_present'] and not header['references_present']
    intent, provenance, shape = None, None, None
    if useful and hit:
        intent, name = hit
        shape, provenance = form(intent, features), 'rule:' + name
    state = ('labeled' if shape else 'niet_in_meetbereik' if excluded else
             'onbruikbaar' if failure else 'pending')
    # Copy time and flags are copy-specific, never part of the header fingerprint.
    fingerprint = digest(json.dumps([sender, message['recips'], features, normalise(header['subject']),
        header['exact_parent'], header['reply_present'], header['references_present'],
        header['thread_excluded'], header['one_to'], header['extra_recipients'], hit], sort_keys=True))
    return (entry['uid'], identity or message['mid'], stamp, peer, parent, bool(root), failure,
            fingerprint, Json(features), state, intent, shape, provenance)


def enqueue(cur, mailbox, lane, item):
    if not item:
        return
    cur.execute('''INSERT INTO relation_work_v2(mailbox,lane,item,due) VALUES(%s,%s,%s,clock_timestamp())
        ON CONFLICT(mailbox,lane,item) DO UPDATE SET revision=relation_work_v2.revision+1,
        due=clock_timestamp(), reason=NULL''', (mailbox,lane,item))


def _managed(cur):
    # Standalone owner-created harvest schemas have no runtime roles or RPCs.
    cur.execute("SELECT current_schema() = 'dokimasia'")
    return cur.fetchone()[0]


def collection_scope(cur, mailbox, *, exclusive=False):
    if _managed(cur):
        cur.execute('SELECT * FROM dokimasia.relation_collection_scope(%s, %s)', (mailbox, exclusive))
    else:
        cur.execute('SELECT activated_at,sent_folder FROM relation_scope_v2 WHERE mailbox=%s AND collect '
                    + ('FOR UPDATE' if exclusive else 'FOR SHARE'), (mailbox,))
    return cur.fetchone()


def latest(cur, mailbox, folder):
    if _managed(cur):
        cur.execute("""SELECT id,period,uidvalidity,ceiling_uid,measure_start,state,scan_start,source,
            coalesce(dokimasia.relation_collection_candidates(mailbox, folder, id), '{}'::bigint[])
            FROM relation_run_v2 WHERE mailbox=%s AND folder=%s ORDER BY id DESC LIMIT 1""", (mailbox,folder))
        return cur.fetchone()
    cur.execute('''SELECT id,period,uidvalidity,ceiling_uid,measure_start,state,scan_start,source,candidate_uids
        FROM relation_run_v2 WHERE mailbox=%s AND folder=%s ORDER BY id DESC LIMIT 1''', (mailbox,folder))
    return cur.fetchone()


def invalidate_generation(cur, mailbox):
    # Contact work rows are the durable keys for both snapshots and their claims.
    # Model work rows fence in-flight results; run-scoped corpus membership (not
    # the immutable, content-addressed embedding) determines vector admission.
    cur.execute('''UPDATE relation_work_v2 SET revision=revision+1,
        due=clock_timestamp(),reason=NULL,lease_token=NULL,lease_until=NULL
        WHERE mailbox=%s''', (mailbox,))


def start(cur, mailbox, folder, source, scan, generation, ceiling, candidates, previous, *, reason=None):
    scope = collection_scope(cur, mailbox, exclusive=True)
    if not scope or scope[0]>scan:
        return None,'disabled'
    if latest(cur, mailbox, folder) != previous:
        return None,'superseded'
    same = (previous and previous[2] == generation and previous[3] <= ceiling and
            scope[0]<=previous[6]<=scan and previous[7]==source and scan-previous[6]<=FRESH)
    if same and previous[5]=='open' and reason is None:
        return previous[0],'resume'
    continuous = same and previous[5] in ('complete','anchor')
    if previous and previous[5]=='open':
        cur.execute('''UPDATE relation_run_v2 SET state='gap',ended_at=clock_timestamp(),
            reason=%s WHERE id=%s AND state='open' ''',(reason or 'ronde_niet_hervatbaar',previous[0]))
    new = not continuous
    period = previous[1] + int(new) if previous else 1
    floor = ceiling if new else previous[3]
    state = 'gap' if reason else 'anchor' if new else 'open'
    cur.execute('''INSERT INTO relation_run_v2(mailbox,folder,source,period,uidvalidity,floor_uid,
        ceiling_uid,scan_start,measure_start,state,ended_at,candidates,reason,candidate_uids)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
               CASE WHEN %s='open' THEN NULL ELSE clock_timestamp() END,%s,%s,%s) RETURNING id''',
        (mailbox,folder,source,period,generation,floor,ceiling,scan,
         scan if new else previous[4],state,state,len(candidates),reason,
         sorted(candidates) if state=='open' else []))
    run = cur.fetchone()[0]
    if previous and previous[2] != generation:
        # The scope lock and latest-run CAS above make the transition and its
        # dirty revisions atomic, including retries of the same scan.
        invalidate_generation(cur, mailbox)
    return run, state


def record(cur, mailbox, folder, uv, run, rows):
    if not collection_scope(cur, mailbox):
        return
    for row in rows:
        cur.execute('''INSERT INTO relation_msg_v2(mailbox,folder,uidvalidity,run_id,uid,mid,copy_at,
            peer,parent,root,failure,fingerprint,features,label_state,intent,shape,provenance)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (mailbox,folder,uidvalidity,uid) DO NOTHING''', (mailbox,folder,uv,run,*row))
        if cur.rowcount:
            enqueue(cur,mailbox,'recompute',row[3])


def finish(cur, mailbox, run):
    if not collection_scope(cur, mailbox):
        return
    cur.execute('''UPDATE relation_run_v2 r SET state=CASE WHEN candidates=(SELECT count(*)
        FROM relation_msg_v2 f WHERE f.run_id=r.id) THEN 'complete' ELSE 'gap' END,
        ended_at=clock_timestamp() WHERE id=%s AND state='open' RETURNING state,source''', (run,))
    result = cur.fetchone()
    if not result or result[0] != 'complete':
        return
    if _managed(cur):
        cur.execute('SELECT * FROM dokimasia.relation_collection_work(%s, %s)', (mailbox, run))
    else:
        cur.execute('''SELECT DISTINCT o.peer,f.mid,f.label_state,f.failure
            FROM relation_msg_v2 f LEFT JOIN relation_msg_v2 o ON o.mailbox=f.mailbox
              AND (o.mid=f.mid OR o.parent=f.mid) WHERE f.run_id=%s AND f.mailbox=%s''', (run, mailbox))
    rows = cur.fetchall()
    # Requeue after publication even if a prior tick overlapped the open round.
    for peer in {r[0] for r in rows}:
        enqueue(cur,mailbox,'recompute',peer)
    if result[1] in ('inbox','sent'):
        for _, item, state, failure in set(rows):
            if not failure and state == 'pending':
                enqueue(cur,mailbox,'label',item)
            if not failure and state == 'labeled' and result[1] == 'inbox':
                enqueue(cur,mailbox,'embed',item)
