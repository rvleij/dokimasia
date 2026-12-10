"""Bounded scheduled rank-2 work. Leases are fenced by token AND revision."""


from uuid import uuid4

from psycopg2.extras import Json, execute_values

from . import relation_embeddings as emb
from . import relation_projection as proj
from .relation_facts import PILOT, enqueue


def take(cur, lane, limit, mailbox=PILOT):
    token = str(uuid4())
    lease_seconds = max(90, emb.label_timeout() + 60) if lane == 'label' else 90
    cur.execute('''WITH picked AS (SELECT w.mailbox,w.lane,w.item FROM relation_work_v2 w
        JOIN relation_scope_v2 s USING(mailbox)
        WHERE w.mailbox=%s AND s.collect AND w.lane=%s AND w.due<=clock_timestamp()
        AND (w.lane<>'recompute' OR w.done_revision<>w.revision OR EXISTS(
            SELECT 1 FROM relation_snapshot_v2 p
            WHERE p.mailbox=w.mailbox AND p.addr=w.item AND p.revision=w.revision AND (
                (p.sources->'expiry'->>'inbox')::timestamptz <= (SELECT scan_start FROM relation_run_v2
                    WHERE mailbox=w.mailbox AND folder='INBOX' AND state='complete' ORDER BY id DESC LIMIT 1)
                OR (p.sources->'expiry'->>'inbox+sent')::timestamptz <= (SELECT min(scan_start) FROM (
                    SELECT DISTINCT ON (folder) scan_start FROM relation_run_v2 WHERE mailbox=w.mailbox
                       AND folder IN ('INBOX',s.sent_folder) AND state='complete' ORDER BY folder,id DESC
                ) AS marks HAVING count(*)=2))))
        AND (w.lease_until IS NULL OR w.lease_until<clock_timestamp())
        ORDER BY w.due,w.item LIMIT %s FOR UPDATE OF w SKIP LOCKED)
        UPDATE relation_work_v2 w SET lease_token=%s, lease_until=clock_timestamp()+(%s || ' seconds')::interval,
        revision=w.revision+CASE WHEN w.done_revision=w.revision THEN 1 ELSE 0 END FROM picked p
        WHERE (w.mailbox,w.lane,w.item)=(p.mailbox,p.lane,p.item) RETURNING w.item,w.revision''',
        (mailbox,lane,limit,token,int(lease_seconds)))
    return token,cur.fetchall()


def owned(cur,lane,item,revision,token,mailbox=PILOT):
    cur.execute('''SELECT 1 FROM relation_work_v2 WHERE mailbox=%s AND lane=%s AND item=%s
        AND revision=%s AND lease_token=%s AND lease_until>=clock_timestamp() FOR UPDATE''',
        (mailbox,lane,item,revision,token))
    return bool(cur.fetchone())


def finish(cur,lane,item,revision,token,reason=None,due=None,mailbox=PILOT):
    cur.execute('''UPDATE relation_work_v2 SET lease_token=NULL,lease_until=NULL,
        reason=CASE WHEN revision=%s THEN %s ELSE reason END,
        due=CASE WHEN revision<>%s THEN due WHEN %s::text IS NOT NULL THEN clock_timestamp()+interval '5 minutes'
                 ELSE %s END,
        done_revision=CASE WHEN revision=%s AND %s::text IS NULL THEN revision ELSE done_revision END
        WHERE mailbox=%s AND lane=%s AND item=%s AND lease_token=%s''',
        (revision,reason,revision,reason,due,revision,reason,mailbox,lane,item,token))


def _input_rows(cur, candidates, source, measure_start, as_of, mailbox=PILOT):
    if not candidates or not as_of:
        return []
    cur.execute('''SELECT f.mid,f.features,f.intent,r.source,f.label_state
        FROM relation_msg_v2 f JOIN relation_run_v2 r ON r.id=f.run_id
        WHERE f.mailbox=%s AND f.mid=ANY(%s) AND r.state='complete' AND f.failure IS NULL
          AND r.folder=%s AND r.period=%s AND f.copy_at>=GREATEST(%s,%s::timestamptz-interval '90 days')
          AND NOT EXISTS(SELECT 1 FROM relation_msg_v2 x JOIN relation_run_v2 xr ON xr.id=x.run_id
              WHERE x.mailbox=f.mailbox AND x.mid=f.mid AND x.fingerprint<>f.fingerprint AND xr.state='complete')
        ORDER BY f.mid,f.copy_at,f.observed_at,f.uid''',(mailbox,candidates,source[0],source[1],measure_start,as_of))
    return cur.fetchall()


def process_model(db,lane,*, key, url=None, transport=emb.request, mailbox=PILOT):
    limit = 16 if lane=='label' else 32
    booking,usage = [],{}
    with db,db.cursor() as cur:
        cur.execute('SELECT 1 FROM relation_scope_v2 WHERE mailbox=%s FOR SHARE', (mailbox,))
        token,work = take(cur,lane,limit,mailbox=mailbox)
        if not work:
            return 0
        scope,sources = proj.source_rows(cur,mailbox)
        current = {}
        for name,folder in [('inbox','INBOX'),('sent',scope['sent_folder'])]:
            if lane=='embed' and name!='inbox':
                continue
            _,period,as_of,start,state,_ = sources[name]
            if state!='complete':
                continue
            for row in _input_rows(cur,[item for item,_ in work],(folder,period),start,as_of,mailbox=mailbox):
                if (lane=='label' and row[4]=='pending') or (lane=='embed' and row[4]=='labeled'):
                    current.setdefault(row[0],row)
        selected = []
        for item,revision in work:
            if item not in current:
                # Source changes can make old work obsolete. Re-enqueue at the next publication.
                finish(cur,lane,item,revision,token,mailbox=mailbox)
                continue
            _,features,intent,*_ = current[item]
            value = emb.embedding_input(intent,features) if lane=='embed' else features
            if lane=='embed':
                cur.execute('SELECT 1 FROM shape_vec_v2 WHERE mailbox=%s AND recipe_version=%s AND mid=%s AND input_digest=%s',
                            (mailbox,emb.RECIPE,item,value[1]))
                if cur.fetchone():
                    finish(cur,lane,item,revision,token,mailbox=mailbox)
                    continue
            selected.append((item,revision,value))
        if not selected:
            return 0
        if lane=='label':
            kept, deferred = [], []
            prepared = None
            for entry in selected:
                cand = kept + [entry]
                try:
                    prepared = emb.label_payload([x[2] for x in cand])
                    kept = cand
                except ValueError:
                    if not kept:
                        raise
                    deferred.append(entry)
            for item, _, _ in deferred:
                cur.execute('''UPDATE relation_work_v2 SET lease_token=NULL,lease_until=NULL
                    WHERE mailbox=%s AND lane=%s AND item=%s AND lease_token=%s''',
                    (mailbox,lane,item,token))
            selected = kept
        else:
            prepared = [x[2][0] for x in selected]
        reason = emb.reserve(cur,lane,booking=booking) if key and (lane!='label' or url) else 'providerroute_niet_beschikbaar'
        if reason:
            for item,rev,_ in selected:
                finish(cur,lane,item,rev,token,reason,mailbox=mailbox)
            return 0
    # Nothing holds a PG transaction or database lock across model IO.
    try:
        outputs = (emb.labels(*prepared,url,key,transport=transport,metrics=usage) if lane=='label'
                   else emb.embeds(prepared,key,transport=transport,usage=usage))
    except Exception as exc:
        with db,db.cursor() as cur:
            emb.close_booking(cur,booking,'timeout' if isinstance(exc,TimeoutError) else 'failed',usage)
            for item,rev,_ in selected:
                finish(cur,lane,item,rev,token,'providerfout_of_ongeldige_respons',mailbox=mailbox)
        return 0
    with db,db.cursor() as cur:
        cur.execute('SELECT 1 FROM relation_scope_v2 WHERE mailbox=%s FOR SHARE', (mailbox,))
        scope, sources = proj.source_rows(cur, mailbox)
        emb.close_booking(cur,booking,'ok',usage)
        if not scope:
            return 0
        for (item,rev,value), result in zip(selected,outputs):
            if not owned(cur,lane,item,rev,token,mailbox=mailbox):
                finish(cur,lane,item,rev,token,'werkrevisie_gewijzigd',mailbox=mailbox)
                continue
            if lane=='embed':
                cur.execute('''INSERT INTO shape_vec_v2(mailbox,recipe_version,mid,input_digest,embedding)
                    VALUES(%s,%s,%s,%s,%s::vector) ON CONFLICT DO NOTHING''',(mailbox,emb.RECIPE,item,value[1],result))
            else:
                cur.execute('''UPDATE relation_msg_v2 f SET intent=%s,shape=%s,provenance=%s,
                    label_state=CASE WHEN %s IS NOT NULL THEN 'labeled' WHEN abstentions>=2 THEN 'onbeslist' ELSE 'pending' END,
                    abstentions=abstentions+CASE WHEN %s IS NULL THEN 1 ELSE 0 END
                    FROM relation_run_v2 r WHERE r.id=f.run_id AND r.state='complete' AND f.mailbox=%s
                    AND f.mid=%s AND label_state='pending' AND f.features=%s
                    AND ((r.folder='INBOX' AND r.period=%s) OR (r.folder=%s AND r.period=%s))
                    RETURNING f.peer,f.label_state,r.source''',
                    (result,emb.form(result,value) if result else None,'model:'+str(prepared[1].get('model') or emb.label_model()) if result else None,
                    result,result,mailbox,item,Json(value),sources['inbox'][1],scope['sent_folder'],sources['sent'][1]))
                rows = cur.fetchall()
                for peer in {row[0] for row in rows}:
                    enqueue(cur,mailbox,'recompute',peer)
                if any(s=='labeled' and source=='inbox' for _,s,source in rows):
                    enqueue(cur,mailbox,'embed',item)
                if any(s=='pending' for _,s,_ in rows):
                    finish(cur,lane,item,rev,token,'label_onthouding',mailbox=mailbox)
                    continue
            finish(cur,lane,item,rev,token,mailbox=mailbox)
    return len(selected)


def contacts(db, limit=200, mailbox=PILOT):
    with db,db.cursor() as cur:
        token,work = take(cur,'recompute',min(200,limit),mailbox=mailbox)
    for item,rev in work:
        with db,db.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            if owned(cur,'recompute',item,rev,token,mailbox=mailbox):
                cur.execute('SELECT clock_timestamp()')
                done,next_change = proj.recompute(cur,mailbox,item,rev,cur.fetchone()[0])
                finish(cur,'recompute',item,rev,token,None if done else 'bronronde_open',next_change,mailbox=mailbox)
            else:
                finish(cur,'recompute',item,rev,token,'werkrevisie_gewijzigd',mailbox=mailbox)
    return len(work)


def publish(db, mailbox=PILOT):
    with db,db.cursor() as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        scope,sources = proj.source_rows(cur,mailbox)
        if not scope or not scope['collect']:
            return False
        cur.execute('SELECT clock_timestamp()')
        start,end,bad,_ = proj.bounds(sources,('inbox',),cur.fetchone()[0])
        if bad:
            return False
        run = sources['inbox'][0]
        cur.execute('SELECT 1 FROM relation_corpus_v2 WHERE run_id=%s AND recipe_version=%s',(run,emb.RECIPE))
        if cur.fetchone():
            return False
        chosen = proj.unique(proj.select(proj.eligible(cur,mailbox,sources),start,end,('inbox',)))
        if any(r['label_state']=='pending' for r in chosen):
            return False
        rows = [r for r in chosen if r['label_state']=='labeled']
        members = [(run,mailbox,emb.RECIPE,r['mid'],emb.embedding_input(r['intent'],r['features'])[1],r['shape']) for r in rows]
        cur.execute('SELECT mid,input_digest FROM shape_vec_v2 WHERE mailbox=%s AND recipe_version=%s AND mid=ANY(%s)',
                    (mailbox,emb.RECIPE,[r['mid'] for r in rows]))
        verified = set(cur.fetchall())
        if not all((r[3],r[4]) in verified for r in members):
            return False
        cur.execute('''INSERT INTO relation_corpus_v2(run_id,recipe_version,coverage) VALUES(%s,%s,%s)
            ON CONFLICT DO NOTHING RETURNING run_id''', (run,emb.RECIPE,Json(dict(basis=len(chosen),gelabeld=len(rows)))))
        if not cur.fetchone():
            return False
        if members:
            execute_values(cur,'INSERT INTO relation_corpus_item_v2(run_id,mailbox,recipe_version,mid,input_digest,shape) VALUES %s',members)
        return True


def _tick_mailbox(db, mailbox, *, label_key='', label_url='', embed_key='', transport=emb.request):
    with db,db.cursor() as cur:
        _,before = proj.source_rows(cur,mailbox)
    labeled = process_model(db,'label',key=label_key,url=label_url,transport=transport,mailbox=mailbox)
    embedded = process_model(db,'embed',key=embed_key,transport=transport,mailbox=mailbox)
    report = dict(label=labeled,embed=embedded,recompute=contacts(db,mailbox=mailbox),published=publish(db,mailbox=mailbox))
    with db,db.cursor() as cur:
        cur.execute('''UPDATE relation_run_v2 SET processed_at=clock_timestamp() WHERE mailbox=%s
            AND id=ANY(%s) AND state='complete' AND processed_at IS NULL''',
            (mailbox,[r[0] for r in before.values() if r[0] is not None]))
        _,sources = proj.source_rows(cur,mailbox)
        report['sources'] = {k:dict(period=r[1],as_of=proj.iso(r[2]),state=r[4],processed_at=proj.iso(r[5]))
                             for k,r in sources.items()}
        cur.execute('''SELECT lane,reason,count(*),min(due) FROM relation_work_v2
            WHERE mailbox=%s AND revision<>done_revision GROUP BY lane,reason ORDER BY lane,reason''',(mailbox,))
        report['pending'] = [dict(lane=lane,reason=reason,n=n,oldest_due=proj.iso(oldest))
                             for lane,reason,n,oldest in cur.fetchall()]
        cur.execute('''SELECT lane,count(*),sum(input_tokens),sum(output_tokens),count(*) FILTER(WHERE result='timeout')
            FROM relation_call_v2 WHERE reserved_at>=
            date_trunc('day',clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' GROUP BY lane''')
        report['usage_today'] = {k:dict(reserved=n,input_tokens=i,output_tokens=o,timeouts=t)
                                 for k,n,i,o,t in cur.fetchall()}
        cur.execute('''SELECT c.coverage,c.published_at FROM relation_corpus_v2 c JOIN relation_run_v2 r ON r.id=c.run_id
            WHERE r.mailbox=%s AND r.id=%s AND c.recipe_version=%s''',(mailbox,sources['inbox'][0],emb.RECIPE))
        if row := cur.fetchone():
            report['corpus'] = dict(sample=row[0],published_at=proj.iso(row[1]))
        cur.execute('''SELECT claim->>'status',claim->>'reason',count(*) FROM relation_case_v2
            WHERE mailbox=%s GROUP BY 1,2 ORDER BY 1,2''',(mailbox,))
        report['live_outcomes'] = [dict(status=s,reason=r,n=n) for s,r,n in cur.fetchall()]
    return report


def tick(db,*, label_key='', label_url='', embed_key='', transport=emb.request):
    with db,db.cursor() as cur:
        cur.execute("SELECT to_regclass('relation_scope_v2')")
        if cur.fetchone()[0] is None:
            return {}
        cur.execute('SELECT mailbox FROM relation_scope_v2 WHERE collect ORDER BY (mailbox = %s) DESC, mailbox', (PILOT,))
        active = [r[0] for r in cur.fetchall()]
        if not active:
            return {}
    reports = {mb: _tick_mailbox(db, mb, label_key=label_key, label_url=label_url,
                                 embed_key=embed_key, transport=transport) for mb in active}
    primary = dict(reports[active[0]])
    if len(active) > 1:
        primary['mailboxes'] = reports
    return primary


def _row_get(row, idx: int, key: str):
    return row[key] if isinstance(row, dict) else row[idx]


def _resolve_table(cur, name: str) -> str | None:
    """Resolve an allowed static table name on search_path or in dokimasia schema."""
    assert name in ('relation_msg_v2', 'relation_call_v2')
    for candidate in (name, f'dokimasia.{name}'):
        cur.execute('SELECT to_regclass(%s) IS NOT NULL AS ok', (candidate,))
        row = cur.fetchone()
        if row and _row_get(row, 0, 'ok'):
            return candidate
    return None


def labeling_telemetry(
    cur,
    *,
    now_ts: float,
    since_7d: float,
    since_30d: float,
    top_n: int = 10,
) -> dict:
    """Read-only, strictly privacy-safe Relation v2 labeling & quota telemetry.

    Returns aggregate counts and ALLOW-filtered feature-pattern clusters only —
    zero subjects, zero sender addresses, zero raw email content, and zero mutation
    of taxonomy.INTENTS.
    """
    from .relation_facts import ALLOW

    hr_lim, day_lim = emb.lane_limits('label')
    out: dict = {
        'window_days': 30,
        'total_30d': 0,
        'by_state': {
            'labeled': 0,
            'onbeslist': 0,
            'pending': 0,
            'onbruikbaar': 0,
            'niet_in_meetbereik': 0,
        },
        'by_source': {'rule': 0, 'model': 0, 'other': 0},
        'unlabeled_total': 0,
        'top_unlabeled_patterns': [],
        'label_quota': {
            'limit_per_hour': hr_lim,
            'limit_per_day': day_lim,
            'reserved_today': 0,
            'utilization_today_pct': 0.0,
            'window_7d': {'reserved': 0, 'ok': 0, 'failed': 0, 'timeout': 0, 'in_flight': 0},
            'window_30d': {'reserved': 0, 'ok': 0, 'failed': 0, 'timeout': 0, 'in_flight': 0},
        },
    }

    msg_tbl = _resolve_table(cur, 'relation_msg_v2')
    if msg_tbl is not None:
        cur.execute(
            f"""SELECT
                label_state,
                CASE
                    WHEN label_state <> 'labeled' THEN NULL
                    WHEN provenance LIKE 'rule:%%' THEN 'rule'
                    WHEN provenance LIKE 'model:%%' THEN 'model'
                    ELSE 'other'
                END AS src,
                count(*)::int AS n,
                count(*) FILTER (
                    WHERE label_state = 'onbeslist'
                       OR (label_state = 'pending' AND abstentions > 0)
                )::int AS unlabeled_n
            FROM {msg_tbl}
            WHERE observed_at >= to_timestamp(%s)
            GROUP BY 1, 2""",
            (since_30d,),
        )
        for row in cur.fetchall():
            state = str(_row_get(row, 0, 'label_state') or '')
            src = _row_get(row, 1, 'src')
            n = int(_row_get(row, 2, 'n') or 0)
            unlabeled_n = int(_row_get(row, 3, 'unlabeled_n') or 0)
            out['total_30d'] += n
            if state in out['by_state']:
                out['by_state'][state] += n
            if state == 'labeled' and src in out['by_source']:
                out['by_source'][src] += n
            out['unlabeled_total'] += unlabeled_n

        cur.execute(
            f"""SELECT
                COALESCE((features->>'attach')::boolean, false) AS attach,
                COALESCE((features->>'listed')::boolean, false) AS listed,
                COALESCE((features->>'reply')::boolean, false) AS reply,
                COALESCE(features->'terms', '[]'::jsonb) AS terms,
                count(*)::int AS n
            FROM {msg_tbl}
            WHERE observed_at >= to_timestamp(%s)
              AND (label_state = 'onbeslist' OR (label_state = 'pending' AND abstentions > 0))
            GROUP BY 1, 2, 3, 4
            ORDER BY n DESC
            LIMIT 50""",
            (since_30d,),
        )
        clusters: dict[tuple[bool, bool, bool, tuple[str, ...]], int] = {}
        for row in cur.fetchall():
            attach = bool(_row_get(row, 0, 'attach'))
            listed = bool(_row_get(row, 1, 'listed'))
            reply = bool(_row_get(row, 2, 'reply'))
            raw_terms = _row_get(row, 3, 'terms')
            n = int(_row_get(row, 4, 'n') or 0)
            # Defense-in-depth: strictly intersect with ALLOW so zero non-allowlisted tokens escape.
            clean_terms = tuple(sorted({
                str(t).strip().lower()
                for t in (raw_terms if isinstance(raw_terms, list) else ())
                if isinstance(t, str) and str(t).strip().lower() in ALLOW
            }))
            key = (attach, listed, reply, clean_terms)
            clusters[key] = clusters.get(key, 0) + n

        ranked = sorted(clusters.items(), key=lambda kv: (-kv[1], kv[0]))[:max(0, int(top_n))]
        out['top_unlabeled_patterns'] = [
            {
                'attach': attach,
                'listed': listed,
                'reply': reply,
                'terms': list(terms),
                'count': count,
            }
            for (attach, listed, reply, terms), count in ranked
        ]

    call_tbl = _resolve_table(cur, 'relation_call_v2')
    if call_tbl is not None:
        cur.execute(
            f"""WITH ref AS (
                SELECT date_trunc('day', to_timestamp(%s) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS day_start
            )
            SELECT
                count(*) FILTER (WHERE reserved_at >= ref.day_start)::int AS reserved_today,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s))::int AS res_7d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result = 'ok')::int AS ok_7d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result = 'failed')::int AS failed_7d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result = 'timeout')::int AS timeout_7d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result IS NULL)::int AS inflight_7d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s))::int AS res_30d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result = 'ok')::int AS ok_30d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result = 'failed')::int AS failed_30d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result = 'timeout')::int AS timeout_30d,
                count(*) FILTER (WHERE reserved_at >= to_timestamp(%s) AND result IS NULL)::int AS inflight_30d
            FROM {call_tbl}
            CROSS JOIN ref
            WHERE lane = 'label'
              AND reserved_at >= LEAST(to_timestamp(%s), ref.day_start)""",
            (
                now_ts,
                since_7d, since_7d, since_7d, since_7d, since_7d,
                since_30d, since_30d, since_30d, since_30d, since_30d,
                since_30d,
            ),
        )
        row = cur.fetchone()
        if row is not None:
            res_today = int(_row_get(row, 0, 'reserved_today') or 0)
            out['label_quota']['reserved_today'] = res_today
            out['label_quota']['utilization_today_pct'] = round(100.0 * res_today / max(day_lim, 1), 1)
            out['label_quota']['window_7d'] = {
                'reserved': int(_row_get(row, 1, 'res_7d') or 0),
                'ok': int(_row_get(row, 2, 'ok_7d') or 0),
                'failed': int(_row_get(row, 3, 'failed_7d') or 0),
                'timeout': int(_row_get(row, 4, 'timeout_7d') or 0),
                'in_flight': int(_row_get(row, 5, 'inflight_7d') or 0),
            }
            out['label_quota']['window_30d'] = {
                'reserved': int(_row_get(row, 6, 'res_30d') or 0),
                'ok': int(_row_get(row, 7, 'ok_30d') or 0),
                'failed': int(_row_get(row, 8, 'failed_30d') or 0),
                'timeout': int(_row_get(row, 9, 'timeout_30d') or 0),
                'in_flight': int(_row_get(row, 10, 'inflight_30d') or 0),
            }

    return out

