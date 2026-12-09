"""Single-attempt transport and recipe shared by live queries and the corpus."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from math import isfinite
from secrets import token_hex
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import taxonomy
from .relation_facts import ALLOW, form

MODEL = 'BAAI/bge-m3'
RECIPE = 'bge-m3:relation-form-v2.1'
EMBED_URL = 'https://api.deepinfra.com/v1/openai/embeddings'
LABEL_MODEL = 'deepseek-v4-flash'
LIMITS = {'label':(2,12),'embed':(2,24),'live':(4,24)}
DIMS = 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, key, payload, timeout):
    req = Request(url, json.dumps(payload,separators=(',',':')).encode('ascii'),
                  {'Authorization': 'Bearer '+key, 'Content-Type':'application/json'}, method='POST')
    with build_opener(NoRedirect()).open(req, timeout=timeout) as reply:
        raw = reply.read(2_000_001)
    if len(raw)>2_000_000:
        raise ValueError('response too large')
    return json.loads(raw)


def embedding_input(intent, features):
    words = sorted(set(features['terms']) & ALLOW)
    signature = form(intent, features)
    text = ' '.join((signature,*words))
    if len(text.encode('utf-8')) > 120:
        raise ValueError('embedding input exceeds conservative token bound')
    return text, sha256(text.encode()).hexdigest()


def vector(value):
    if (not isinstance(value,list) or len(value)!=DIMS or any(type(x) not in (int,float) or
            not isfinite(x) or abs(x)>1e6 for x in value) or sum(x*x for x in value)<1e-20):
        raise ValueError('invalid embedding')
    return json.dumps(value,separators=(',',':'),allow_nan=False)


def embeds(inputs, key, *, timeout=15, transport=request, usage=None):
    if not 1<=len(inputs)<=32:
        raise ValueError('embedding batch size')
    answer = transport(EMBED_URL,key,dict(model=MODEL,input=inputs), timeout)
    items = answer['data']
    if answer.get('model', MODEL)!=MODEL or len(items)!=len(inputs) or any(type(x['index']) is not int for x in items):
        raise ValueError('embedding response mismatch')
    by_index = {x['index']:vector(x['embedding']) for x in items}
    if set(by_index)!=set(range(len(inputs))):
        raise ValueError('embedding item mismatch')
    if usage is not None:
        tokens = answer.get('usage',{}).get('prompt_tokens')
        if type(tokens) is int and 0<=tokens<=128*len(inputs):
            usage.update(input=tokens,output=0)
    return [by_index[i] for i in range(len(inputs))]


def label_payload(features):
    if not 1<=len(features)<=16:
        raise ValueError('label batch size')
    codes = [token_hex(4) for _ in features]
    if len(set(codes)) != len(codes):
        raise ValueError('duplicate local label ID')
    rows = [[code, int(f['attach']), int(f['listed']), int(f['reply']),
             sorted(set(f['terms']) & ALLOW)] for code,f in zip(codes,features)]
    allowed = list(taxonomy.INTENTS)
    prompt = ('Numbered intents starting at 0: '+json.dumps(allowed,ensure_ascii=True,separators=(',',':'))+
              '\nRows [id,attachment,list,reply,terms]: '+json.dumps(rows,separators=(',',':')))
    system = ('Classify headers only. Use null unless supported. Return JSON {"items":'
              '[[exact id,intent number or null,confidence 0 to 1],...]}. No other text.')
    if len((system+prompt).encode('utf-8'))>1800:  # byte-token upper bound + reserve for chat framing
        raise ValueError('label input exceeds conservative token bound')
    payload = dict(model=LABEL_MODEL,temperature=0,max_tokens=768,
        response_format={'type':'json_object'}, messages=[dict(role='system',content=system),dict(role='user',content=prompt)])
    return codes, payload


def labels(codes, payload, url, key, *, timeout=20, transport=request, metrics=None):
    response = transport(url.rstrip('/')+'/chat/completions',key,payload,timeout)
    usage = response.get('usage', {})
    if (type(usage.get('prompt_tokens')) is not int or not 0 <= usage['prompt_tokens']<=2048 or
        type(usage.get('completion_tokens')) is not int or not 0 <= usage['completion_tokens']<=768):
        raise ValueError('unverified token budget')
    if metrics is not None:
        metrics.update(input=usage['prompt_tokens'],output=usage['completion_tokens'])
    choices = response['choices']
    if len(choices)!=1 or choices[0]['finish_reason']!='stop':
        raise ValueError('incomplete label response')
    result = json.loads(choices[0]['message']['content'])['items']
    if len(result)!=len(codes):
        raise ValueError('incomplete label batch')
    out = {}
    for ident, label, score in result:
        if (ident not in codes or ident in out or (label is not None and
            (type(label) is not int or not 0 <= label < len(taxonomy.INTENTS))) or
            type(score) not in (int,float) or not 0<=score<=1):
            raise ValueError('invalid label result')
        out[ident] = taxonomy.INTENTS[label] if label is not None and score>=0.80 else None
    return [out[k] for k in codes]


def reserve(cur, lane, live_key=None, *, booking=None):
    """This reservation MUST commit before the caller does any network IO."""
    cur.execute("SELECT pg_try_advisory_xact_lock(824813, %s)", (list(LIMITS).index(lane),))
    if not cur.fetchone()[0]:
        return 'reservering_bezet'
    cur.execute('''WITH t AS (SELECT clock_timestamp() AS n)
        SELECT count(*) FILTER(WHERE reserved_at>t.n-interval '60 minutes'),count(*) FILTER(
            WHERE reserved_at>=date_trunc('day',t.n AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
        FROM relation_call_v2 CROSS JOIN t WHERE lane=%s AND reserved_at>=LEAST(
            t.n-interval '60 minutes', date_trunc('day',t.n AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')''', (lane,))
    if any(a>=b for a,b in zip(cur.fetchone(),LIMITS[lane])):
        return 'labelbudget_op' if lane=='label' else 'embeddingbudget_op'
    cur.execute('''INSERT INTO relation_call_v2(lane,live_key) VALUES(%s,%s)
        ON CONFLICT (live_key) DO NOTHING RETURNING id''', (lane,live_key))
    row = cur.fetchone()
    if booking is not None and row:
        booking.append(row[0])
    return None if row else 'poging_al_gereserveerd'


def close_booking(cur, booking, status, usage):
    if booking:
        cur.execute('''UPDATE relation_call_v2 SET result=%s,input_tokens=%s,output_tokens=%s
            WHERE id=%s AND result IS NULL''',(status,usage.get('input'),usage.get('output'),booking[0]))
