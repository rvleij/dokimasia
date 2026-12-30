"""Single-attempt transport and recipe shared by live queries and the corpus."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from math import isfinite
import os
from secrets import token_hex
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import llm_transport, taxonomy
from .relation_facts import ALLOW, form

MODEL = 'BAAI/bge-m3'
RECIPE = 'bge-m3:relation-form-v2.2'
EMBED_URL = 'https://api.deepinfra.com/v1/openai/embeddings'
LABEL_MODEL = 'deepseek-v4-flash'
LABEL_REASONING_EFFORT = ''
LABEL_MAX_TOKENS = 0
LABEL_TIMEOUT = 120
LABEL_TEMPERATURE: float | None = 0.0
LABEL_COMPLETION_TOKEN_MAX = 65536
VALID_REASONING_EFFORTS = ('', 'none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max')
LIMITS = {'label': (4, 48), 'embed': (2, 24), 'live': (4, 24)}
LIMIT_MAX = 500
_LIMIT_ENV_VARS = {
    'label': ('DOKIMASIA_RELATION_LABEL_LIMIT_HOUR', 'DOKIMASIA_RELATION_LABEL_LIMIT_DAY'),
    'embed': ('DOKIMASIA_RELATION_EMBED_LIMIT_HOUR', 'DOKIMASIA_RELATION_EMBED_LIMIT_DAY'),
    'live': ('DOKIMASIA_RELATION_LIVE_LIMIT_HOUR', 'DOKIMASIA_RELATION_LIVE_LIMIT_DAY'),
}
DIMS = 1024


def _parse_limit_value(raw: object, name: str) -> int:
    if isinstance(raw, bool):
        raise ValueError(f'{name} must be an integer in 1..{LIMIT_MAX}, got {raw!r}')
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text or not (text.isascii() and text.isdigit()):
            raise ValueError(f'invalid {name}: {raw!r} (expected integer in 1..{LIMIT_MAX})')
        val = int(text, 10)
    else:
        raise ValueError(f'invalid {name}: {raw!r} (expected integer in 1..{LIMIT_MAX})')
    if not (1 <= val <= LIMIT_MAX):
        raise ValueError(f'{name} must be in 1..{LIMIT_MAX}, got {val}')
    return val


def lane_limits(lane: str, *, env=None) -> tuple[int, int]:
    """Return validated (per_hour, per_day) quota limits for a Relation v2 lane."""
    if lane not in LIMITS:
        raise ValueError(f'unknown relation lane: {lane!r}')
    environ = os.environ if env is None else env
    default_hour, default_day = LIMITS[lane]
    hour_var, day_var = _LIMIT_ENV_VARS[lane]
    raw_hour = environ.get(hour_var, '')
    raw_day = environ.get(day_var, '')
    per_hour = (
        _parse_limit_value(raw_hour, hour_var)
        if str(raw_hour).strip()
        else _parse_limit_value(default_hour, f'LIMITS[{lane!r}][0]')
    )
    per_day = (
        _parse_limit_value(raw_day, day_var)
        if str(raw_day).strip()
        else _parse_limit_value(default_day, f'LIMITS[{lane!r}][1]')
    )
    if per_hour > per_day:
        raise ValueError(
            f'invalid limits for lane {lane!r}: per_hour ({per_hour}) must be <= per_day ({per_day})'
        )
    return per_hour, per_day


def resolved_limits(*, env=None) -> dict[str, tuple[int, int]]:
    """Return validated (per_hour, per_day) quota limits for all Relation v2 lanes."""
    return {lane: lane_limits(lane, env=env) for lane in LIMITS}


def label_model() -> str:
    raw = os.environ.get('DOKIMASIA_RELATION_LABEL_MODEL', '').strip()
    return raw or LABEL_MODEL


def label_api_format() -> str:
    raw = os.environ.get('DOKIMASIA_RELATION_LABEL_API_FORMAT', '').strip().lower()
    if not raw:
        return 'auto'
    if raw not in llm_transport.VALID_API_FORMATS:
        raise ValueError(f'invalid DOKIMASIA_RELATION_LABEL_API_FORMAT: {raw!r}')
    return raw


def label_reasoning_effort() -> str:
    raw = os.environ.get('DOKIMASIA_RELATION_LABEL_REASONING_EFFORT')
    val = (LABEL_REASONING_EFFORT if raw is None else raw).strip().lower()
    if val not in VALID_REASONING_EFFORTS:
        raise ValueError(f'invalid DOKIMASIA_RELATION_LABEL_REASONING_EFFORT: {val!r}')
    return val


def label_max_tokens() -> int:
    raw = os.environ.get('DOKIMASIA_RELATION_LABEL_MAX_TOKENS', '').strip()
    if not raw:
        val = LABEL_MAX_TOKENS
    else:
        try:
            val = int(raw)
        except ValueError as exc:
            raise ValueError(f'invalid DOKIMASIA_RELATION_LABEL_MAX_TOKENS: {raw!r}') from exc
    if type(val) is not int or val < 0:
        raise ValueError(f'DOKIMASIA_RELATION_LABEL_MAX_TOKENS must be an integer >= 0, got {val!r}')
    return val


def label_timeout() -> int:
    raw = os.environ.get('DOKIMASIA_RELATION_LABEL_TIMEOUT', '').strip()
    if not raw:
        val = LABEL_TIMEOUT
    else:
        try:
            val = int(raw)
        except ValueError as exc:
            raise ValueError(f'invalid DOKIMASIA_RELATION_LABEL_TIMEOUT: {raw!r}') from exc
    if type(val) is not int or val < 1:
        raise ValueError(f'DOKIMASIA_RELATION_LABEL_TIMEOUT must be an integer >= 1, got {val!r}')
    return val


def label_temperature() -> float | None:
    raw = os.environ.get('DOKIMASIA_RELATION_LABEL_TEMPERATURE', '').strip()
    if not raw:
        return LABEL_TEMPERATURE
    if raw.lower() == 'omit':
        return None
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f'invalid DOKIMASIA_RELATION_LABEL_TEMPERATURE: {raw!r}') from exc
    if not isfinite(val) or not (0.0 <= val <= 2.0):
        raise ValueError(f'DOKIMASIA_RELATION_LABEL_TEMPERATURE must be in 0.0..2.0 or omit, got {raw!r}')
    return val


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, key, payload, timeout, *, headers=None):
    hdrs = headers if headers is not None else {'Authorization': 'Bearer '+key, 'Content-Type':'application/json'}
    req = Request(url, json.dumps(payload,separators=(',',':')).encode('ascii'),
                  hdrs, method='POST')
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
    payload = dict(
        model=label_model(),
        response_format={'type':'json_object'},
        messages=[dict(role='system',content=system),dict(role='user',content=prompt)],
    )
    temp = label_temperature()
    if temp is not None:
        payload['temperature'] = temp
    max_tok = label_max_tokens()
    if max_tok > 0:
        payload['max_tokens'] = max_tok
    effort = label_reasoning_effort()
    if effort:
        payload['reasoning_effort'] = effort
    return codes, payload


def _anthropic_label_payload(payload: dict) -> dict:
    temp_env_explicit = bool(os.environ.get('DOKIMASIA_RELATION_LABEL_TEMPERATURE', '').strip())
    cfg_stub = type('_LabelCfg', (), {
        'model': payload['model'],
        'max_tokens': payload.get('max_tokens', 0),
        'reasoning_effort': payload.get('reasoning_effort', ''),
        'temperature': payload.get('temperature'),
        'temperature_explicit': temp_env_explicit,
    })()
    return llm_transport.build_anthropic_payload(cfg_stub, list(payload.get('messages') or ()))


def labels(codes, payload, url, key, *, timeout=None, transport=request, metrics=None, api_format=None):
    eff_timeout = label_timeout() if timeout is None else timeout
    fmt = llm_transport.resolve_api_format(url, api_format or label_api_format())
    if fmt == 'anthropic':
        target_url = llm_transport.endpoint_url(url, 'anthropic')
        req_payload = _anthropic_label_payload(payload)
        if transport is request:
            response = transport(
                target_url,
                key,
                req_payload,
                eff_timeout,
                headers=llm_transport.request_headers(key, api_format='anthropic'),
            )
        else:
            response = transport(target_url, key, req_payload, eff_timeout)
        usage = response.get('usage')
        if (
            not isinstance(usage, dict)
            or type(usage.get('input_tokens')) is not int
            or type(usage.get('output_tokens')) is not int
            or 'prompt_tokens' in usage
            or 'completion_tokens' in usage
        ):
            raise ValueError('unverified token budget')
        try:
            tok_in, tok_out, _ = llm_transport.extract_reply_usage(
                response, str(payload.get('model') or ''), error_cls=ValueError,
            )
        except ValueError as exc:
            raise ValueError('unverified token budget') from exc
        if not (0 <= tok_in <= 2048 and 0 <= tok_out <= LABEL_COMPLETION_TOKEN_MAX):
            raise ValueError('unverified token budget')
        if metrics is not None:
            metrics.update(input=tok_in, output=tok_out)
        if response.get('stop_reason') != 'end_turn':
            raise ValueError('incomplete label response')
        try:
            text = llm_transport.extract_reply_content(response, error_cls=ValueError)
        except ValueError as exc:
            raise ValueError('incomplete label response') from exc
        if text is None:
            raise ValueError('incomplete label response')
        result = json.loads(text)['items']
    else:
        response = transport(url.rstrip('/')+'/chat/completions',key,payload,eff_timeout)
        usage = response.get('usage', {})
        if (type(usage.get('prompt_tokens')) is not int or not 0 <= usage['prompt_tokens']<=2048 or
            type(usage.get('completion_tokens')) is not int or not 0 <= usage['completion_tokens']<=LABEL_COMPLETION_TOKEN_MAX):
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
    limits = lane_limits(lane)
    cur.execute("SELECT pg_try_advisory_xact_lock(824813, %s)", (list(LIMITS).index(lane),))
    if not cur.fetchone()[0]:
        return 'reservering_bezet'
    cur.execute('''WITH t AS (SELECT clock_timestamp() AS n)
        SELECT count(*) FILTER(WHERE reserved_at>t.n-interval '60 minutes'),count(*) FILTER(
            WHERE reserved_at>=date_trunc('day',t.n AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
        FROM relation_call_v2 CROSS JOIN t WHERE lane=%s AND reserved_at>=LEAST(
            t.n-interval '60 minutes', date_trunc('day',t.n AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')''', (lane,))
    if any(a>=b for a,b in zip(cur.fetchone(),limits)):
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
