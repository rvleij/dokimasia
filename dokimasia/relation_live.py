"""Post-assessment context only. The mail path never waits on this lane past 1.5s."""
from contextlib import closing
from datetime import datetime, timezone
import logging
import os
from queue import Empty, Queue
from threading import BoundedSemaphore, Thread
from time import monotonic

import psycopg2
from psycopg2.extras import Json

from . import relation_embeddings as emb
from .baseline import Baseline
from . import relation_projection as proj
from .relation_facts import DEFINITION, FRESH, PILOT, digest, header_form, mid

BUDGET = 1.5
# A DNS failure or slow body stream must not create an unbounded thread backlog.
SINGLE = BoundedSemaphore(1)
log = logging.getLogger(__name__)


def match(cur, corpus, mailbox, query, message_mid):
    return Baseline.lookup_current_vector(cur, mailbox, corpus, emb.RECIPE, query, message_mid)


def prepare(cur, mailbox, uv, uid, message_mid, first_seen):
    # Live matching needs only the active Inbox generation. The projection
    # worker's source_rows also reads Sent configuration and processing state.
    cur.execute('''SELECT i.period, i.state FROM relation_scope_v2 s
        LEFT JOIN LATERAL (
            SELECT period, state FROM relation_run_v2
            WHERE mailbox=s.mailbox AND folder='INBOX' AND scan_start>=s.activated_at
            ORDER BY id DESC LIMIT 1
        ) i ON true WHERE s.mailbox=%s AND s.collect AND s.live_nn''', (mailbox,))
    active = cur.fetchone()
    if not active:
        return None,None,None,'uitgeschakeld'
    cur.execute('''SELECT f.mid,f.observed_at,f.intent,f.features,r.state
        FROM relation_msg_v2 f JOIN relation_run_v2 r ON r.id=f.run_id
        WHERE f.mailbox=%s AND f.folder='INBOX' AND f.uidvalidity=%s AND f.uid=%s''',(mailbox,uv,uid))
    exact = cur.fetchone()
    if exact:
        if exact[0]!=message_mid:
            return None,None,None,'bronbinding_onzeker'
        first_seen = min(first_seen,exact[1])
    cur.execute('''SELECT 1 FROM relation_msg_v2 WHERE mailbox=%s AND mid=%s AND folder='INBOX'
          AND (uidvalidity,uid)<>(%s,%s) LIMIT 1''',(mailbox,message_mid,uv,uid))
    if cur.fetchone():
        return None,None,None,'bronbinding_onzeker'
    cur.execute('''SELECT r.id,r.scan_start,r.measure_start,r.state,c.published_at,c.coverage
        FROM relation_run_v2 r LEFT JOIN relation_corpus_v2 c ON c.run_id=r.id AND c.recipe_version=%s
        WHERE r.mailbox=%s AND r.folder='INBOX' AND r.period=%s AND r.uidvalidity=%s AND r.scan_start<=%s
        ORDER BY r.id DESC LIMIT 1''',(emb.RECIPE,mailbox,active[0],uv,first_seen))
    row = cur.fetchone()
    if (not row or row[3]!='complete' or not row[4] or row[4]>=first_seen or
            active[1] not in ('complete','open')):
        return None,None,None,'corpus_onvolledig'
    return row,(exact[2:4] if exact and exact[4]=='complete' and exact[2] else None),None,None


def _context(dsn, mailbox, uv, uid, message_mid, first_seen, form, key, deadline, transport):
    booking,usage = [],{}
    with closing(psycopg2.connect(dsn,connect_timeout=2,application_name='dokimasia-relation-live')) as db:
        def limit(cur):
            ms = max(200,min(700,int((deadline-monotonic())*1000)))
            cur.execute('SELECT set_config(%s,%s,true)', ('statement_timeout',str(ms)))

        def store(result):
            with db,db.cursor() as cur:
                limit(cur)
                emb.close_booking(cur,booking,'ok' if result['status']=='actueel' else
                                  'timeout' if result['reason']=='livebudget_op' else 'failed',usage)
                cur.execute('''INSERT INTO relation_case_v2(mailbox,uidvalidity,uid,definition_version,source_digest,claim)
                    SELECT m.mailbox,m.uidvalidity,m.uid,%s,COALESCE(d.source_digest,%s),%s FROM mail m
                    LEFT JOIN LATERAL (SELECT source_digest FROM decision d WHERE d.mailbox=m.mailbox
                        AND d.kind='mail' AND d.source_id=%s ORDER BY d.source_version DESC LIMIT 1) d ON true
                    WHERE m.mailbox=%s AND m.uidvalidity=%s AND m.uid=%s AND m.status='classified'
                    ON CONFLICT DO NOTHING''', (DEFINITION,'assessment:'+message_mid,Json(result),
                    f'{uv}:{uid}',mailbox,uv,uid))
            return result

        with db,db.cursor() as cur:
            limit(cur)
            cur.execute("SELECT to_regclass('relation_scope_v2')")
            if cur.fetchone()[0] is None:
                return None
            # Never issue a second provider call for a case that has already reached a terminal outcome.
            cur.execute('''SELECT 1 FROM relation_case_v2 WHERE mailbox=%s AND uidvalidity=%s AND uid=%s
                AND definition_version=%s''',(mailbox,uv,uid,DEFINITION))
            if cur.fetchone():
                return None
            row,exact,_,reason = prepare(cur,mailbox,uv,uid,message_mid,first_seen)
            intent = form[1][0] if form[1] else exact[0] if exact and exact[1]==form[0] else None
            if reason=='uitgeschakeld':
                return None
            if row:
                corpus,end,begin,_,_,sample = row
                start = max(end-proj.WINDOW,begin)
                if datetime.now(timezone.utc)-end > FRESH:
                    reason = 'corpus_verouderd'
                elif sample['gelabeld']<5:
                    reason = 'corpus_te_klein'
                elif not intent:
                    reason = 'querykopvorm_onbeslist'
                elif not key:
                    reason = 'providerroute_niet_beschikbaar'
                elif deadline-monotonic() < 0.25:
                    reason = 'livebudget_op'
                else:
                    reason = emb.reserve(cur,'live',digest(f'{mailbox}:{uv}:{uid}:{emb.RECIPE}'),booking=booking)
            else:
                start,end,sample = None,None,{}
        if reason:
            return store(proj.claim('inbox',start,end,reason=reason,sample=sample))
        try:
            remaining = deadline-monotonic()-0.25
            if remaining<=0:
                raise TimeoutError()
            query = emb.embeds([emb.embedding_input(intent,form[0])[0]],key,
                               timeout=remaining,transport=transport,usage=usage)[0]
            if monotonic()>=deadline-0.06:
                raise TimeoutError()
            with db,db.cursor() as cur:
                cur.execute('SET TRANSACTION READ ONLY')
                limit(cur)
                hit = match(cur,corpus,mailbox,query,message_mid)
            if monotonic()>=deadline-0.02:
                raise TimeoutError()
            if hit and hit[1]>=5:
                return store(proj.claim('inbox',start,end,status='actueel',sample=sample,value=hit[0]))
            reason = 'corpus_te_klein_na_uitsluiting'
        except TimeoutError:
            reason = 'livebudget_op'
        except Exception:
            reason = 'providerfout_of_ongeldige_vector' if monotonic()<deadline else 'livebudget_op'
        return store(proj.claim('inbox',start,end,reason=reason,sample=sample))


def capture(dsn, mailbox, uv, uid, message_id, first_seen, msg, facts, *, key=None, transport=emb.request):
    entered = monotonic()
    message_mid = mid(message_id)
    if not mailbox or not message_mid or not uv or not dsn or not SINGLE.acquire(blocking=False):
        return None
    deadline = entered+BUDGET
    result = Queue(1)

    def run():
        try:
            form = header_form(msg.get('Subject',''),facts['from_addr'],facts['registrable_domain'],
                               msg.get('Content-Type',''),msg.get('List-Id'),
                               msg.get_all('In-Reply-To') or msg.get_all('References'),'i')
            result.put_nowait(_context(dsn,mailbox,uv,uid,message_mid,first_seen,form,
                os.environ.get('DOKIMASIA_RELATION_LIVE_KEY','') if key is None else key,deadline,transport))
        except Exception as exc:
            log.warning('relation context unavailable: %s',type(exc).__name__)
        finally:
            SINGLE.release()

    try:
        Thread(target=run,daemon=True,name='relation-live').start()
    except Exception:
        SINGLE.release()
        return None
    try:
        return result.get(timeout=max(0,deadline-monotonic()-0.015))
    except Empty:
        log.info('relation query unavailable: livebudget_op')
        return None


def case(cur, mailbox, uv, uid, source_digest, now):
    cur.execute('''SELECT c.claim,s.activated_at,active.uidvalidity AS active_uidvalidity
        FROM relation_case_v2 c JOIN relation_scope_v2 s USING(mailbox)
        LEFT JOIN LATERAL (SELECT uidvalidity FROM relation_run_v2 WHERE mailbox=c.mailbox
            AND folder='INBOX' AND scan_start>=s.activated_at ORDER BY id DESC LIMIT 1) active ON true
        WHERE c.mailbox=%s AND c.uidvalidity=%s AND c.uid=%s AND c.definition_version=%s
          AND c.source_digest=%s AND s.collect AND s.live_nn''',(mailbox,uv,uid,DEFINITION,source_digest))
    row = cur.fetchone()
    if not row:
        return None
    claim = dict(row['claim'] if isinstance(row,dict) else row[0])
    activation = row['activated_at'] if isinstance(row,dict) else row[1]
    as_of = datetime.fromisoformat(claim['as_of']) if claim['as_of'] else None
    current_uv = row['active_uidvalidity'] if isinstance(row,dict) else row[2]
    if current_uv is not None and current_uv != uv:
        claim.update(status='niet_beschikbaar',reason='bronbinding_onzeker')
        claim.pop('value',None)
    elif as_of and (as_of>now or now-as_of>FRESH or as_of<activation):
        claim.update(status='verouderd',reason='corpus_verouderd')
        claim.pop('value',None)
    return claim
