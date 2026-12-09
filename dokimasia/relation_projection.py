"""Versioned read-only claims and deterministic contact recomputation."""
from collections import defaultdict
from datetime import timedelta, timezone
from statistics import median

from psycopg2.extras import Json

from .relation_facts import DEFINITION, FOLLOW, FRESH, WINDOW

NAMES = {'shape_seen':'Waargenomen kopvormen','shapes_top':'Meest waargenomen kopvormen',
         'reply_rate':'Sent-kopie gekoppeld binnen 7 dagen',
         'reply_latency_h':'Mediane tijd tussen gekoppelde kopieën',
         'initiations':'Starts waargenomen in Sent',
         'twin':'Meest vergelijkbare kopvorm in de gemeten set'}


def iso(stamp):
    return stamp.astimezone(timezone.utc).isoformat() if stamp else None


def claim(source, start=None, end=None, *, status='niet_beschikbaar', reason=None, sample=None, value=None):
    out = dict(definition_version=DEFINITION, source=source, window_start=iso(start), as_of=iso(end),
               status=status, reason=reason, sample=sample or {})
    if status == 'actueel':
        out['value'] = value
    return out


def source_rows(cur, mailbox):
    cur.execute('''SELECT s.collect,s.shapes,s.replies,s.starts,s.live_nn,s.sent_folder,
          i.id AS iid,i.period AS iperiod,i.scan_start AS iscan,i.measure_start AS istart,i.state AS istate,
          i.processed_at AS iprocessed,
          o.id AS oid,o.period AS operiod,o.scan_start AS oscan,o.measure_start AS ostart,o.state AS ostate,
          o.processed_at AS oprocessed
        FROM relation_scope_v2 s
        LEFT JOIN LATERAL (SELECT * FROM relation_run_v2 WHERE mailbox=s.mailbox AND folder='INBOX'
          AND scan_start>=s.activated_at
          ORDER BY id DESC LIMIT 1) i ON true
        LEFT JOIN LATERAL (SELECT * FROM relation_run_v2 WHERE mailbox=s.mailbox AND folder=s.sent_folder
          AND scan_start>=s.activated_at
          ORDER BY id DESC LIMIT 1) o ON true WHERE s.mailbox=%s''', (mailbox,))
    row = cur.fetchone()
    if not row:
        return None, {}
    values = list(row.values()) if isinstance(row, dict) else row
    return dict(zip(('collect','shapes','replies','starts','live_nn','sent_folder'),values[:6])), {
        'inbox':tuple(values[6:12]), 'sent':tuple(values[12:18])}


def bounds(sources, names, now, *, require_ack=False):
    selected = [sources.get(name) for name in names]
    if any(not x or not x[0] or not x[2] or x[4] == 'anchor' for x in selected):
        return None,None,'niet_beschikbaar','geen_voltooide_bronronde'
    if any(x[4] != 'complete' for x in selected):
        return None,None,'verouderd','scangat_of_open_ronde'
    if require_ack and any(not x[5] for x in selected):
        return None,None,'verouderd','bronronde_niet_verwerkt'
    if now.utcoffset() is None:
        return None,None,'niet_beschikbaar','ongeldige_datagrens'
    if any(t is None or t.utcoffset() is None for x in selected for t in x[2:4]):
        return None,None,'niet_beschikbaar','ongeldige_datagrens'
    end = min(x[2] for x in selected)
    start = max(end-WINDOW, *(x[3] for x in selected))
    if end > now or start > end or any(x[2] > now for x in selected):
        return None,None,'niet_beschikbaar','ongeldige_datagrens'
    if now-end > FRESH:
        return start,end,'verouderd','bronronde_ouder_dan_twee_uur'
    return start,end,None,None


def eligible(cur, mailbox, sources, addr=None):
    """Only current periods for admission; inspect complete aliases for conflicting metadata."""
    i, o = (sources.get(k, (None,)*5) for k in ('inbox','sent'))
    params = [mailbox, i[1],i[0],o[1],o[0]]
    peer = ''
    if addr is not None:
        peer = 'AND f.peer=%s'
        params.append(addr)
    cur.execute('''SELECT f.mid,f.peer,f.parent,f.root,f.copy_at,f.label_state,f.intent,f.shape,f.features,
        r.source,f.failure, f.observed_at, EXISTS (
            SELECT 1 FROM relation_msg_v2 cf JOIN relation_run_v2 cr ON cr.id=cf.run_id
            WHERE cf.mailbox=f.mailbox AND cf.mid=f.mid AND cf.fingerprint<>f.fingerprint
                AND cr.state='complete') AS conflict
        FROM relation_msg_v2 f JOIN relation_run_v2 r ON r.id=f.run_id
        WHERE f.mailbox=%s AND r.state='complete' AND
        ((r.source='inbox' AND r.period=%s AND r.id<=%s) OR
         (r.source='sent' AND r.period=%s AND r.id<=%s AND
            r.folder=(SELECT sent_folder FROM relation_scope_v2 WHERE mailbox=f.mailbox))) ''' + peer +
        ''' ORDER BY f.copy_at NULLS LAST, f.observed_at, r.source, f.uid, f.mid''', params)
    keys = ('mid','peer','parent','root','copy_at','label_state','intent','shape','features',
            'source','failure','observed_at','conflict')
    return [dict(zip(keys, r.values() if isinstance(r,dict) else r)) for r in cur.fetchall()]


def select(rows, start, end, names):
    return [r for r in rows if r['source'] in names and not r['failure'] and not r['conflict']
            and r['copy_at'] and start <= r['copy_at'] < end]


def unique(rows, *, by_source=False):
    by_mid = {}
    for r in rows:
        by_mid.setdefault((r['source'],r['mid']) if by_source else r['mid'], r)
    return list(by_mid.values())


def derive(rows, sources, now):
    out, expiry = {}, {}
    for names in (('inbox',), ('inbox','sent')):
        source = '+'.join(names)
        claims = ('shape_seen','shapes_top') if len(names) == 1 else ('reply_rate','reply_latency_h','initiations')
        start,end,bad,reason = bounds(sources,names,now)
        if bad:
            out.update((k,claim(source,start,end,status=bad,reason=reason)) for k in claims)
            continue
        events = []
        for r in rows:
            stamp = r['copy_at']
            if stamp and r['source'] in names and not r['failure'] and not r['conflict']:
                epsilon = timedelta(microseconds=1)
                deadlines = [stamp+epsilon,stamp+WINDOW+epsilon]
                if len(names)>1 and r['source']=='inbox' and r['root']:
                    deadlines.append(stamp+FOLLOW)
                events.extend(x for x in deadlines if x>end)
        expiry[source] = min(events,default=None)
        chosen = unique(select(rows,start,end,names))
        rejects = [r for r in rows if r['source'] in names and
                   (r['failure']=='onbruikbaar' or r['conflict']) and
                   ((r['copy_at'] is not None and start<=r['copy_at']<end) or
                    (r['copy_at'] is None and start<=r.get('observed_at',start)<end))]
        if len(names) == 1:
            labeled = [r for r in chosen if r['label_state'] == 'labeled']
            pending = sum(r['label_state']=='pending' for r in chosen)
            sample = dict(basis=len(chosen), gelabeld=len(labeled), open=pending, buiten_meting=len(rejects),
                          onbeslist=sum(r['label_state']=='onbeslist' for r in chosen))
            groups = defaultdict(list)
            for row in labeled:
                groups[row['shape']].append(row['copy_at'])
            dist = [dict(vorm=k,aantal=len(v),eerste=iso(min(v)),laatste=iso(max(v)))
                    for k,v in sorted(groups.items(),key=lambda it:(-len(it[1]),it[0]))]
            status = ('verouderd' if pending else 'onvoldoende_steekproef' if len(labeled)<5 else
                      'onvolledige_dekking' if len(labeled)*10 < len(chosen)*9 else 'actueel')
            for k,val in zip(claims,(dist,dist[:3])):
                out[k] = claim(source,start,end,status=status,reason='labelwerk_open' if pending else None,
                               sample=sample,value=val)
            continue
        root_of, roots, pairs, unresolved, linked = {}, {}, {}, [], {}
        # Strictly earlier and same peer. A References-only observation is never an edge.
        for r in chosen:
            key, parent, stamp = r['mid'],r['parent'],r['copy_at']
            if r['root']:
                roots[key] = r
                root_of[key] = key
            elif parent in root_of and linked[parent]['copy_at'] < stamp and linked[parent]['peer'] == r['peer']:
                ancestor = root_of[parent]
                root_of[key] = ancestor
                base = roots[ancestor]
                if (r['source']=='sent' and linked[parent]['source']=='inbox' and base['source']=='inbox'
                        and stamp < base['copy_at']+FOLLOW):
                    pairs.setdefault(ancestor,(stamp-linked[parent]['copy_at']).total_seconds()/3600)
            elif r['source']=='sent' and parent:
                unresolved.append(stamp)
            linked[key] = r
        mature = {k:r for k,r in roots.items() if r['source']=='inbox' and r['copy_at']+FOLLOW <= end}
        undecided = sum(k not in pairs and any(r['copy_at'] < s < r['copy_at']+FOLLOW for s in unresolved)
                        for k,r in mature.items())
        positive = [pairs[k] for k in mature if k in pairs]
        n = len(mature)-undecided
        sample = dict(volgroeid=len(mature), gekoppeld=len(positive), basis=n, onbeslist=undecided,
                      buiten_meting=len(rejects))
        base_status = ('onvolledige_dekking' if rejects or undecided*10>len(mature) else
                       'onvoldoende_steekproef' if n<10 else 'actueel')
        out['reply_rate'] = claim(source,start,end,status=base_status,sample=sample,
            value=dict(aantal=len(positive),basis=n,percentage=round(100*len(positive)/n,1)) if n else None)
        out['reply_latency_h'] = claim(source,start,end,status=base_status if base_status!='actueel' else
            'actueel' if len(positive)>=5 else 'onvoldoende_steekproef',sample=sample,
            value=dict(uren=median(positive),paren=len(positive)) if positive else None)
        n = len(roots)
        sent = sum(r['source']=='sent' for r in roots.values())
        out['initiations'] = claim(source,start,end,
            status='onvolledige_dekking' if rejects else 'actueel' if n>=5 else 'onvoldoende_steekproef',
            sample=dict(basis=n,buiten_meting=len(rejects)),value=dict(aantal=sent,basis=n))
    return out, expiry


def recompute(cur, mailbox, addr, revision, now):
    scope,sources = source_rows(cur,mailbox)
    if not scope or not scope['collect'] or any(r[4]=='open' for r in sources.values()):
        return False,None
    rows = eligible(cur,mailbox,sources,addr)
    result,expires = derive(rows,sources,now)
    if result['shape_seen'].get('reason') == 'labelwerk_open':
        cur.execute('''SELECT reason FROM relation_work_v2 WHERE mailbox=%s AND lane='label'
            AND item=ANY(%s) AND reason IS NOT NULL
            ORDER BY (reason='labelbudget_op') DESC, reason LIMIT 1''', (mailbox,
            [r['mid'] for r in rows if r['source']=='inbox' and r['label_state']=='pending']))
        if row := cur.fetchone():
            for key in ('shape_seen','shapes_top'):
                result[key]['reason'] = row[0]
    cur.execute('''INSERT INTO relation_snapshot_v2(mailbox,addr,definition_version,revision,sources,claims)
        VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''', (mailbox,addr,DEFINITION,revision,
        Json({**{k:[v[1],iso(v[2])] for k,v in sources.items()},
              'expiry':{k:iso(v) for k,v in expires.items()}}),Json(result)))
    return True,min((v for v in expires.values() if v is not None),default=None)


def current(cur, mailbox, addr, now):
    scope,sources = source_rows(cur,mailbox)
    if not scope:
        return {}
    cur.execute('''SELECT s.sources,s.claims,w.revision,w.done_revision,w.due FROM relation_work_v2 w
        LEFT JOIN LATERAL (SELECT sources,claims FROM relation_snapshot_v2 s WHERE s.mailbox=w.mailbox
          AND s.addr=w.item AND definition_version=%s ORDER BY revision DESC LIMIT 1) s ON true
        WHERE w.mailbox=%s AND w.lane='recompute' AND w.item=%s''', (DEFINITION,mailbox,addr))
    data = cur.fetchone()
    stamps, stored, rev, done, due = (list(data.values()) if isinstance(data,dict) else data) if data else ({},{},0,0,None)
    out = {}
    for name in NAMES:
        if name=='twin':
            continue
        is_shape = name.startswith('shape')
        names = ('inbox',) if is_shape else ('inbox','sent')
        start,end,bad,reason = bounds(sources,names,now,require_ack=True)
        prior = (stored or {}).get(name)
        flag = 'shapes' if is_shape else 'starts' if name=='initiations' else 'replies'
        src = '+'.join(names)
        expiry = ((stamps or {}).get('expiry') or {}).get(src)
        if not scope['collect'] or not scope[flag]:
            out[name] = claim(src,status='uitgeschakeld')
        elif bad:
            out[name] = claim(src,status=bad,reason=reason)
            if prior:
                out[name]['as_of'] = prior['as_of']
                out[name]['window_start'] = prior['window_start']
        elif rev!=done or (expiry and expiry<=iso(end)):
            out[name] = claim(src,status='verouderd',reason='afleiding_open')
            if prior:
                out[name]['as_of'] = prior['as_of']
                out[name]['window_start'] = prior['window_start']
        elif not prior or not prior['as_of'] or any((stamps or {}).get(k,[None])[0]!=sources[k][1] for k in names):
            out[name] = claim(src,start,end,status='onvoldoende_steekproef',reason='geen_actuele_contactafleiding')
        else:
            out[name] = dict(prior,as_of=iso(end),window_start=iso(start))
    out['twin'] = claim('inbox',status='niet_beschikbaar' if scope['collect'] and scope['live_nn'] else 'uitgeschakeld')
    return out
