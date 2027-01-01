"""Mailbox boundaries shared by the PostgreSQL and SQLite ledgers.

Legacy global tables are retained for audit/rollback, never promoted to scoped trust.
No implicit mailbox discovery: callers must bind the store before using scoped APIs.
"""
from __future__ import annotations
import json
import pathlib
import time
from .features import subject_key

SCOPED_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_novelty_ok (
 mailbox TEXT NOT NULL, addr TEXT NOT NULL,
 decided_at DOUBLE PRECISION NOT NULL, until_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,addr));

CREATE TABLE IF NOT EXISTS vt_cache (
 mailbox TEXT NOT NULL, host TEXT NOT NULL, result TEXT NOT NULL,
 expires_at DOUBLE PRECISION NOT NULL, PRIMARY KEY(mailbox,host));
CREATE TABLE IF NOT EXISTS vt_quota_state (
 id INTEGER PRIMARY KEY, disabled_until DOUBLE PRECISION NOT NULL, reason TEXT NOT NULL,
 last_paced_at DOUBLE PRECISION NOT NULL DEFAULT 0);
INSERT INTO vt_quota_state(id,disabled_until,reason) VALUES(1,0,'') ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS vt_delivery_budget (
 mailbox TEXT NOT NULL, uidvalidity BIGINT NOT NULL, uid BIGINT NOT NULL,
 live_requests INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(mailbox,uidvalidity,uid));
CREATE TABLE IF NOT EXISTS vt_counts (bucket TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS vt_requests (token TEXT PRIMARY KEY, requested_at DOUBLE PRECISION NOT NULL);
CREATE INDEX IF NOT EXISTS vt_request_time ON vt_requests(requested_at);
CREATE TABLE IF NOT EXISTS vt_metrics (status TEXT PRIMARY KEY, n INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS ledger_correspondents (
 mailbox TEXT NOT NULL, addr TEXT NOT NULL, sent_to INTEGER NOT NULL,
 heard_from INTEGER NOT NULL, checked_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,addr));
CREATE TABLE IF NOT EXISTS ledger_own_domain_floor (
 mailbox TEXT NOT NULL, thread_key TEXT NOT NULL, raised_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,thread_key));
CREATE TABLE IF NOT EXISTS ledger_reputation (
 mailbox TEXT NOT NULL, key_type TEXT NOT NULL, key TEXT NOT NULL,
 verdict TEXT, stage TEXT, action TEXT, dossier TEXT, updated_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,key_type,key));
CREATE INDEX IF NOT EXISTS mail_mailbox_mid ON mail(mailbox,message_id);
CREATE INDEX IF NOT EXISTS mail_mailbox_sender_time ON mail(mailbox,from_addr,first_seen);
CREATE INDEX IF NOT EXISTS escalation_mailbox_time ON escalations(mailbox,created_at);
CREATE TABLE IF NOT EXISTS payment_anchors (
 mailbox TEXT NOT NULL, from_addr TEXT NOT NULL, iban TEXT NOT NULL,
 verified_by TEXT NOT NULL, source_message_id TEXT NOT NULL,
 verified_at DOUBLE PRECISION NOT NULL, PRIMARY KEY(mailbox,from_addr,iban));
CREATE TABLE IF NOT EXISTS payment_observations (
 mailbox TEXT NOT NULL, from_addr TEXT NOT NULL, message_id TEXT NOT NULL,
 iban TEXT NOT NULL, body TEXT NOT NULL, source TEXT NOT NULL,
 anchor_status TEXT NOT NULL, observed_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,from_addr,message_id,iban));
CREATE TABLE IF NOT EXISTS payment_attachment_anchor_candidates (
 mailbox TEXT NOT NULL, from_addr TEXT NOT NULL, message_id TEXT NOT NULL,
 iban TEXT NOT NULL, attachment_sha256 TEXT NOT NULL DEFAULT '',
 observed_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,from_addr,message_id,iban));
-- Metadata-only shared correlation, deliberately not a reputation key.
CREATE TABLE IF NOT EXISTS campaign_locks (
 sender_domain TEXT NOT NULL, shape TEXT NOT NULL,
 PRIMARY KEY(sender_domain,shape));
CREATE TABLE IF NOT EXISTS shared_campaigns (
 ref TEXT PRIMARY KEY, sender_domain TEXT NOT NULL, shape TEXT NOT NULL,
 anchored_at DOUBLE PRECISION NOT NULL);
CREATE INDEX IF NOT EXISTS shared_campaign_window ON shared_campaigns(sender_domain,shape,anchored_at);
CREATE TABLE IF NOT EXISTS campaign_observations (
 mailbox TEXT NOT NULL, message_token TEXT NOT NULL, ref TEXT NOT NULL,
 observed_at DOUBLE PRECISION NOT NULL, PRIMARY KEY(mailbox,message_token));
CREATE INDEX IF NOT EXISTS campaign_observation_ref ON campaign_observations(ref,mailbox);
CREATE INDEX IF NOT EXISTS campaign_observation_expiry ON campaign_observations(observed_at);
CREATE TABLE IF NOT EXISTS ledger_bills (
 mailbox TEXT NOT NULL, from_addr TEXT NOT NULL, message_id TEXT,
 payee TEXT, amount_cents INTEGER, currency TEXT, due_date TEXT,
 invoice_no TEXT, iban TEXT, created_at DOUBLE PRECISION NOT NULL);
CREATE INDEX IF NOT EXISTS ledger_bills_context ON ledger_bills(mailbox,from_addr,payee,created_at);
"""

class ScopedLedger:
    def novelty_ok(self, addr, *, now=None):
        """Exact address and bound mailbox only; expiry is strict, no trust writes."""
        now = time.time() if now is None else float(now)
        return bool(self._rows(
            'SELECT 1 FROM ledger_novelty_ok WHERE mailbox=? AND addr=? AND until_at>?',
            (self._scope(), addr, now)))

    def vt_cached(self, host, *, now):
        rows = self._rows('SELECT result FROM vt_cache WHERE mailbox=? AND host=? AND expires_at>?',
                          (self._scope(), host, now))
        return json.loads(rows[0]['result']) if rows else None

    def vt_cache_put(self, host, result, *, now, ttl):
        self._write('INSERT INTO vt_cache(mailbox,host,result,expires_at) VALUES(?,?,?,?) ON CONFLICT(mailbox,host) DO UPDATE SET result=excluded.result,expires_at=excluded.expires_at',
                    (self._scope(), host, json.dumps(result), now + ttl))

    def vt_metric(self, status):
        self._write('INSERT INTO vt_metrics(status,n) VALUES(?,1) ON CONFLICT(status) DO UPDATE SET n=vt_metrics.n+1', (status,))

    def _vt_lock(self):
        self._write('BEGIN' if hasattr(self, 'dsn') else 'BEGIN IMMEDIATE')
        if hasattr(self, 'dsn'):
            try:
                self._write("SET LOCAL lock_timeout='500ms'")
                self._write("SET LOCAL statement_timeout='1500ms'")
                self._rows('SELECT id FROM vt_quota_state WHERE id=1 FOR UPDATE')
            except BaseException:
                self._write('ROLLBACK')
                raise

    def _vt_operator_mailbox(self):
        # Ops envelope is intentionally routed to the configured operator, never a mailbox owner.
        from . import instance as _instance
        if _instance.has_explicit_instance():
            inst = _instance.current_instance()
            ops = inst.operator_labels
            return inst.address_for(ops[0]) if ops else inst.address_for(inst.mailbox_labels[0])
        return self._scope() if getattr(self, 'mailbox', '') else ''

    @staticmethod
    def _vt_threshold(env_name, default, *, minimum=1):
        import os
        raw = os.environ.get(env_name, '').strip()
        if not raw:
            return default
        try:
            val = int(raw)
        except ValueError:
            return default
        return max(minimum, val)

    def _vt_health_state_locked(self):
        defaults = {
            'fail_count': 0,
            'first_fail_at': 0.0,
            'last_fail_kind': '',
            'rate429_count': 0,
            'first_429_at': 0.0,
            'alerted_until': 0.0,
            'last_outage_alert_at': 0.0,
        }
        rows = self._rows('SELECT v FROM meta WHERE k=?', ('vt:health_state',))
        if not rows:
            return defaults
        try:
            parsed = json.loads(rows[0]['v'])
            if isinstance(parsed, dict):
                defaults.update({k: parsed[k] for k in defaults if k in parsed})
        except (ValueError, TypeError):
            pass
        return defaults

    def _save_vt_health_state_locked(self, health):
        self._write(
            'INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',
            ('vt:health_state', json.dumps(health, sort_keys=True)),
        )

    def _vt_disable_locked(self, until, reason, now, *, notify=True):
        state = self._rows('SELECT * FROM vt_quota_state WHERE id=1')[0]
        if notify:
            health = self._vt_health_state_locked()
            if float(health.get('alerted_until') or 0.0) <= now:
                from . import i18n
                self.add_alert(
                    'ops',
                    i18n.t('ops.vt_disabled', reason=reason, until=int(until)),
                    mailbox=self._vt_operator_mailbox(),
                )
                health['alerted_until'] = max(float(health.get('alerted_until') or 0.0), float(until))
                self._save_vt_health_state_locked(health)
        if until > state['disabled_until']:
            self._write('UPDATE vt_quota_state SET disabled_until=?,reason=? WHERE id=1', (until, reason))

    def vt_disable(self, until, reason, *, now, notify=True):
        self._vt_lock()
        try:
            self._vt_disable_locked(until, reason, now, notify=notify)
            self._write('COMMIT')
        except BaseException:
            self._write('ROLLBACK')
            raise

    def vt_record_outcome(self, status, *, now):
        status = str(status or '').strip().lower()
        now = float(now)
        self._vt_lock()
        try:
            health = self._vt_health_state_locked()
            if status in ('ok', 'unknown'):
                if any((health['fail_count'], health['first_fail_at'], health['last_fail_kind'],
                        health['rate429_count'], health['first_429_at'])):
                    health.update(fail_count=0, first_fail_at=0.0, last_fail_kind='',
                                  rate429_count=0, first_429_at=0.0)
                    self._save_vt_health_state_locked(health)
            elif status in ('timeout', 'api_error', 'invalid', 'unavailable'):
                circuit_failures = self._vt_threshold('DOKIMASIA_VT_CIRCUIT_FAILURES', 3)
                cooldown_s = self._vt_threshold('DOKIMASIA_VT_OUTAGE_COOLDOWN_S', 300)
                min_failures = self._vt_threshold('DOKIMASIA_VT_OUTAGE_MIN_FAILURES', 5)
                window_s = self._vt_threshold('DOKIMASIA_VT_OUTAGE_WINDOW_S', 900, minimum=0)
                repeat_s = self._vt_threshold('DOKIMASIA_VT_OUTAGE_ALERT_REPEAT_S', 21600)
                health['fail_count'] = int(health.get('fail_count') or 0) + 1
                if float(health.get('first_fail_at') or 0.0) <= 0.0:
                    health['first_fail_at'] = now
                health['last_fail_kind'] = status
                if health['fail_count'] >= circuit_failures:
                    self._vt_disable_locked(now + cooldown_s, 'outage_cooldown', now, notify=False)
                elapsed = now - float(health['first_fail_at'])
                since_alert = now - float(health.get('last_outage_alert_at') or 0.0)
                if (health['fail_count'] >= min_failures
                        and elapsed >= window_s
                        and since_alert >= repeat_s):
                    from . import i18n
                    self.add_alert(
                        'ops',
                        i18n.t(
                            'ops.vt_outage',
                            failures=health['fail_count'],
                            minutes=max(1, int(elapsed // 60)),
                            reason=status,
                            until=int(now + cooldown_s),
                        ),
                        mailbox=self._vt_operator_mailbox(),
                    )
                    health['last_outage_alert_at'] = now
                self._save_vt_health_state_locked(health)
            elif status == 'quota':
                soft_429_s = self._vt_threshold('DOKIMASIA_VT_429_SOFT_PAUSE_S', 120)
                alert_window_s = self._vt_threshold('DOKIMASIA_VT_429_ALERT_WINDOW_S', 600, minimum=0)
                stale_429_s = self._vt_threshold('DOKIMASIA_VT_429_STALE_S', 3600)
                first_429 = float(health.get('first_429_at') or 0.0)
                if first_429 <= 0.0 or (now - first_429) > stale_429_s:
                    health['rate429_count'] = 1
                    health['first_429_at'] = now
                else:
                    health['rate429_count'] = int(health.get('rate429_count') or 0) + 1
                self._save_vt_health_state_locked(health)
                if health['rate429_count'] >= 2 and (now - float(health['first_429_at'])) >= alert_window_s:
                    self._vt_disable_locked(now + 3600, 'api_429', now, notify=True)
                else:
                    self._vt_disable_locked(now + soft_429_s, 'api_429_backoff', now, notify=False)
            self._write('COMMIT')
        except BaseException:
            self._write('ROLLBACK')
            raise

    def vt_quota_disabled_until(self):
        rows = self._rows('SELECT disabled_until FROM vt_quota_state WHERE id=1')
        return float(rows[0]['disabled_until']) if rows else 0.0

    def _has_vt_delivery_budget_locked(self):
        if hasattr(self, 'dsn'):
            rows = self._rows(
                "SELECT (to_regclass('dokimasia.vt_delivery_budget') IS NOT NULL "
                "OR to_regclass('vt_delivery_budget') IS NOT NULL) AS ok"
            )
            return bool(rows and rows[0]['ok'])
        rows = self._rows("SELECT name FROM sqlite_master WHERE type='table' AND name='vt_delivery_budget'")
        return bool(rows)

    def vt_reserve(
        self,
        *,
        now,
        background=False,
        delivery_key=None,
        max_delivery_live=10,
        paced_min_interval_s=16.0,
        paced_minute_reserve=1,
    ):
        from datetime import datetime, timezone, timedelta
        dt = datetime.fromtimestamp(now, timezone.utc)
        day_end = dt.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
        month_end = (dt.replace(day=28, hour=0, minute=0, second=0, microsecond=0) + timedelta(days=4)).replace(day=1)
        windows = [(f'minute:{int(now // 60)}', 4, (int(now // 60)+1)*60),
                   (f'day:{dt:%Y-%m-%d}', 500, day_end.timestamp()),
                   (f'month:{dt:%Y-%m}', 15500, month_end.timestamp())]
        norm_dk = None
        if isinstance(delivery_key, (tuple, list)) and len(delivery_key) == 3:
            dk_mb = str(delivery_key[0] or '').strip().lower()
            try:
                dk_uv = int(delivery_key[1])
                dk_uid = int(delivery_key[2])
            except (TypeError, ValueError):
                dk_mb = ''
                dk_uv = -1
                dk_uid = -1
            if dk_mb and dk_uv >= 0 and dk_uid >= 0:
                norm_dk = (dk_mb, dk_uv, dk_uid)
        self._vt_lock()
        try:
            status = 'disabled'
            qrow = self._rows('SELECT * FROM vt_quota_state WHERE id=1')[0]
            if float(qrow['disabled_until']) <= now:
                status = 'ok'
                # Check the longest window first; no counters are ever reset/deleted.
                for bucket, limit, end in reversed(windows[1:]):
                    rows = self._rows('SELECT n FROM vt_counts WHERE bucket=?', (bucket,))
                    if rows and rows[0]['n'] >= limit:
                        status = 'quota'
                        self._vt_disable_locked(end, bucket.split(':')[0] + '_limit', now, notify=True)
                        break
                recent = self._rows('SELECT COUNT(*) AS n, MIN(requested_at) AS first FROM vt_requests WHERE requested_at>?', (now - 60,))[0]
                if status == 'ok' and recent['n'] >= 4:
                    status = 'quota'
                    self._vt_disable_locked(float(recent['first']) + 60, 'minute_limit', now, notify=False)
                if status == 'ok' and background:
                    bg_minute_cap = max(1, 4 - max(0, int(paced_minute_reserve)))
                    if recent['n'] >= bg_minute_cap:
                        status = 'reserved'
                    else:
                        last_paced = float(qrow.get('last_paced_at') or 0.0) if hasattr(qrow, 'get') else float(qrow['last_paced_at']) if 'last_paced_at' in qrow.keys() else 0.0
                        if last_paced > 0.0 and (now - last_paced) < float(paced_min_interval_s):
                            status = 'paced'
                has_budget_tbl = False
                if status == 'ok' and norm_dk is not None:
                    has_budget_tbl = self._has_vt_delivery_budget_locked()
                    if has_budget_tbl:
                        brows = self._rows(
                            'SELECT live_requests FROM vt_delivery_budget WHERE mailbox=? AND uidvalidity=? AND uid=?',
                            norm_dk,
                        )
                        used = int(brows[0]['live_requests']) if brows else 0
                        if used >= max(1, int(max_delivery_live)):
                            status = 'delivery_cap'
                if status == 'ok':
                    import uuid
                    self._write('DELETE FROM vt_requests WHERE requested_at<?', (now - 7200,))
                    self._write('INSERT INTO vt_requests(token,requested_at) VALUES(?,?)', (uuid.uuid4().hex, now))
                    for bucket, _, _ in windows:
                        self._write('INSERT INTO vt_counts(bucket,n) VALUES(?,1) ON CONFLICT(bucket) DO UPDATE SET n=vt_counts.n+1', (bucket,))
                    if background and ('last_paced_at' in qrow.keys()):
                        self._write('UPDATE vt_quota_state SET last_paced_at=? WHERE id=1', (float(now),))
                    if norm_dk is not None and has_budget_tbl:
                        self._write(
                            'INSERT INTO vt_delivery_budget(mailbox,uidvalidity,uid,live_requests) VALUES(?,?,?,1) '
                            'ON CONFLICT(mailbox,uidvalidity,uid) DO UPDATE SET live_requests=vt_delivery_budget.live_requests+1',
                            norm_dk,
                        )
            self._write('COMMIT')
            return status
        except BaseException:
            self._write('ROLLBACK')
            raise

    def campaign_metadata(self, domain, shape, message_id, *, now=None, write=False, in_transaction=False):
        from .campaign_metadata import campaign
        return campaign(self, domain, shape, message_id, now=now, write=write, in_transaction=in_transaction)

    def correspondent_anomalies(self, addr, message_id, *, now=None):
        from .campaign_metadata import anomalies
        return anomalies(self, addr, message_id, now=now)

    def ingest_reputation(self, path):
        from .feedback import valid_feedback, matches_incident
        import hashlib
        mailbox=self._scope()
        if not path:return 0
        p=pathlib.Path(path).expanduser()
        if not p.exists():return 0
        key='reputation_offset:'+mailbox+':'+hashlib.sha256(str(p.resolve()).encode()).hexdigest()
        rows=self._rows('SELECT v FROM meta WHERE k=?',(key,))
        start=int(rows[0]['v']) if rows else 0
        if p.stat().st_size<start:start=0
        applied=0;consumed=start
        # One transaction: scoped reputation, exact queue transition and cursor advance
        # commit together. A crash cannot teach half a conclusion or lose a queued incident.
        self._write('BEGIN')
        try:
            with p.open('rb') as fh:
                fh.seek(start)
                for line in fh:
                    if not line.endswith(b'\n'):break
                    consumed+=len(line)
                    try:obj=json.loads(line)
                    except (ValueError,UnicodeError):continue
                    if not valid_feedback(obj,mailbox):continue
                    if obj.get('escalation_id'):
                        candidates=self._rows("SELECT * FROM escalations WHERE mailbox=? AND id=? AND status='queued'",(mailbox,obj['escalation_id']))
                    else:
                        candidates=self._rows("SELECT * FROM escalations WHERE mailbox=? AND message_id=? AND status='queued'",(mailbox,obj['message_id']))
                    candidates=[r for r in candidates if matches_incident(obj,r)]
                    if len(candidates)!=1:continue
                    incident=candidates[0]
                    lock = getattr(self, 'lock_feedback_incident', None)
                    if lock is not None:
                        incident = lock(mailbox, incident['id'])
                        if incident is None or not matches_incident(obj, incident):
                            continue
                    now=time.time()
                    for kt,k in (('sender',incident['from_addr']),('campaign',incident['campaign'])):
                        if k:self._write('INSERT INTO ledger_reputation(mailbox,key_type,key,verdict,stage,action,dossier,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(mailbox,key_type,key) DO UPDATE SET verdict=excluded.verdict,stage=excluded.stage,action=excluded.action,dossier=excluded.dossier,updated_at=excluded.updated_at',(mailbox,kt,k,obj['verdict'],str(obj.get('stage') or ''),str(obj.get('action') or ''),obj['dossier'],now))
                    self._write("UPDATE escalations SET status='investigated',dossier=?,tier3_verdict=?,tier3_action=?,investigated_at=? WHERE mailbox=? AND id=? AND status='queued'",(obj['dossier'],obj['verdict'],str(obj.get('action') or ''),now,mailbox,incident['id']))
                    applied+=1
            if consumed!=start:self._write('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',(key,str(consumed)))
            self._write('COMMIT')
        except BaseException:
            self._write('ROLLBACK');raise
        return applied

    def verify_payment_anchor(self, from_addr, iban, *, verified_by, source_message_id):
        from .bills import valid_iban
        sender = str(from_addr or '').strip().lower()
        iban=iban.replace(' ','').upper()
        if not sender or not verified_by or not source_message_id or not valid_iban(iban):
            raise ValueError('verified anchor requires sender, valid account and explicit verification provenance')
        scope = self._scope()
        if hasattr(self, 'dsn'):
            lock_key = f'payment-anchor:{scope.strip().lower()}:{sender}'
            self._write('BEGIN')
            try:
                self._rows('SELECT pg_advisory_xact_lock(hashtextextended(?, 0))', (lock_key,))
                try:
                    self._write('SAVEPOINT mg_vpa_trust')
                    self._write(
                        "INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at,trust_state,revoked_at,revoked_by) "
                        "VALUES(?,?,?,?,?,?,'verified',NULL,NULL) "
                        "ON CONFLICT(mailbox,from_addr,iban) DO UPDATE SET "
                        "verified_by=excluded.verified_by,source_message_id=excluded.source_message_id,"
                        "verified_at=excluded.verified_at,trust_state='verified',revoked_at=NULL,revoked_by=NULL",
                        (scope, sender, iban, verified_by, source_message_id, time.time()),
                    )
                    self._write('RELEASE SAVEPOINT mg_vpa_trust')
                except Exception:
                    self._write('ROLLBACK TO SAVEPOINT mg_vpa_trust')
                    self._write('RELEASE SAVEPOINT mg_vpa_trust')
                    self._write(
                        'INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at) '
                        'VALUES(?,?,?,?,?,?) ON CONFLICT(mailbox,from_addr,iban) DO UPDATE SET '
                        'verified_by=excluded.verified_by,source_message_id=excluded.source_message_id,'
                        'verified_at=excluded.verified_at',
                        (scope, sender, iban, verified_by, source_message_id, time.time()),
                    )
                self._write('COMMIT')
                return
            except BaseException:
                self._write('ROLLBACK')
                raise
        self._write('INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at) VALUES(?,?,?,?,?,?) ON CONFLICT(mailbox,from_addr,iban) DO UPDATE SET verified_by=excluded.verified_by,source_message_id=excluded.source_message_id,verified_at=excluded.verified_at',(scope,sender,iban,verified_by,source_message_id,time.time()))

    def payment_anchors(self, from_addr):
        return self._rows('SELECT * FROM payment_anchors WHERE mailbox=? AND lower(from_addr)=lower(?)',(self._scope(),from_addr))

    def domain_payment_anchors(self, from_addr, registrable_domain):
        """Return mailbox-scoped payment_anchors for sibling addresses at the same non-shared domain.

        Excludes the exact `from_addr` and strictly verifies `tenant_registrable_domain` in Python
        so subdomains, case differences, and multi-tenant private suffixes stay safely isolated.
        """
        from . import baseline as _baseline, features as _features

        sender = str(from_addr or '').strip().lower()
        raw_dom = str(registrable_domain or '').strip().lower().rstrip('.')
        if not raw_dom:
            return []
        target_reg = _features.tenant_registrable_domain(raw_dom)
        if (
            not target_reg
            or '.' not in target_reg
            or _baseline.is_shared_sender_domain(raw_dom)
            or _features.is_shared_mailbox_domain(raw_dom)
            or _baseline.is_shared_sender_domain(target_reg)
            or _features.is_shared_mailbox_domain(target_reg)
        ):
            return []
        scope = self._scope()
        rows = self._rows(
            "SELECT * FROM payment_anchors WHERE mailbox=? AND lower(from_addr) != lower(?) "
            "AND (lower(from_addr) LIKE ? OR lower(from_addr) LIKE ?)",
            (scope, sender, f'%@{target_reg}', f'%@%.{target_reg}'),
        )
        out = []
        for row in rows:
            cand = str((row.get('from_addr') if isinstance(row, dict) else '') or '').strip().lower()
            if not cand or cand == sender or '@' not in cand:
                continue
            cand_dom = cand.rsplit('@', 1)[-1].strip().rstrip('.')
            if _features.tenant_registrable_domain(cand_dom) != target_reg:
                continue
            out.append(row)
        return out

    def record_observed_first_iban_anchor(self, from_addr, iban, *, source_message_id, verified_by='observed:investigator_context'):
        """Atomically record a first-time IBAN baseline ONLY when this sender has zero existing anchors.

        Never overwrites, promotes, or appends alongside an existing verified, observed, or revoked anchor.
        Returns True if a new first-IBAN baseline was inserted, False if any anchor already existed.
        """
        from .bills import valid_iban
        sender = str(from_addr or '').strip().lower()
        iban_norm = str(iban or '').replace(' ', '').upper()
        mid = str(source_message_id or '').strip()
        prov = str(verified_by or '').strip()
        if not sender or not mid or not prov or not valid_iban(iban_norm):
            raise ValueError('observed anchor requires sender, valid IBAN, provenance, and source_message_id')
        scope = self._scope()
        if hasattr(self, 'dsn'):
            lock_key = f'payment-anchor:{scope.strip().lower()}:{sender}'
            self._write('BEGIN')
            try:
                self._rows('SELECT pg_advisory_xact_lock(hashtextextended(?, 0))', (lock_key,))
                existing = self._rows(
                    'SELECT 1 AS ok FROM payment_anchors WHERE lower(mailbox)=lower(?) AND lower(from_addr)=lower(?) LIMIT 1',
                    (scope, sender),
                )
                if existing:
                    self._write('COMMIT')
                    return False
                try:
                    self._write('SAVEPOINT mg_obs_trust')
                    inserted = self._write(
                        "INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at,trust_state) "
                        "VALUES(?,?,?,?,?,?,'observed') ON CONFLICT(mailbox,from_addr,iban) DO NOTHING",
                        (scope, sender, iban_norm, prov, mid, time.time()),
                    ) == 1
                    self._write('RELEASE SAVEPOINT mg_obs_trust')
                except Exception:
                    self._write('ROLLBACK TO SAVEPOINT mg_obs_trust')
                    self._write('RELEASE SAVEPOINT mg_obs_trust')
                    inserted = self._write(
                        'INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at) '
                        'VALUES(?,?,?,?,?,?) ON CONFLICT(mailbox,from_addr,iban) DO NOTHING',
                        (scope, sender, iban_norm, prov, mid, time.time()),
                    ) == 1
                self._write('COMMIT')
                return inserted
            except BaseException:
                self._write('ROLLBACK')
                raise
        existing = self._rows(
            'SELECT 1 AS ok FROM payment_anchors WHERE mailbox=? AND lower(from_addr)=lower(?) LIMIT 1',
            (scope, sender),
        )
        if existing:
            return False
        inserted = self._write(
            'INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at) '
            'SELECT ?,?,?,?,?,? WHERE NOT EXISTS ('
            'SELECT 1 FROM payment_anchors WHERE mailbox=? AND lower(from_addr)=lower(?)'
            ')',
            (scope, sender, iban_norm, prov, mid, time.time(), scope, sender),
        ) == 1
        if inserted:
            self.db.commit()
        return inserted

    def _has_table(self, table_name: str) -> bool:
        try:
            if hasattr(self, 'dsn'):
                rows = self._rows("SELECT to_regclass(?) IS NOT NULL AS ok", (table_name,))
                return bool(rows and rows[0].get('ok'))
            rows = self._rows("SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name=?", (table_name,))
            return bool(rows)
        except Exception:
            return False

    def trusted_link_hosts(self) -> frozenset[tuple[str, str]]:
        """Active mailbox-scoped (sender_domain, href_host) pairs."""
        box = self._scope().strip().lower()
        if not box or not self._has_table('trusted_link_hosts'):
            return frozenset()
        try:
            rows = self._rows(
                "SELECT sender_domain, href_host FROM trusted_link_hosts "
                "WHERE mailbox=? AND revoked_at IS NULL",
                (box,),
            )
            return frozenset(
                (str(r['sender_domain']).strip().lower(), str(r['href_host']).strip().lower())
                for r in rows
                if r.get('sender_domain') and r.get('href_host')
            )
        except Exception:
            return frozenset()

    def trusted_sister_domains(self) -> frozenset[tuple[str, str]]:
        """Active mailbox-scoped (sender_domain, related_domain) pairs."""
        box = self._scope().strip().lower()
        if not box or not self._has_table('trusted_sister_domains'):
            return frozenset()
        try:
            rows = self._rows(
                "SELECT sender_domain, related_domain FROM trusted_sister_domains "
                "WHERE mailbox=? AND revoked_at IS NULL",
                (box,),
            )
            return frozenset(
                (str(r['sender_domain']).strip().lower(), str(r['related_domain']).strip().lower())
                for r in rows
                if r.get('sender_domain') and r.get('related_domain')
            )
        except Exception:
            return frozenset()

    def list_approved_link_hosts(self, *, include_revoked: bool = False) -> list[dict]:
        box = self._scope().strip().lower()
        if not box or not self._has_table('trusted_link_hosts'):
            return []
        clause = "" if include_revoked else " AND revoked_at IS NULL"
        return [
            dict(r) for r in self._rows(
                f"SELECT id, mailbox, sender_domain, href_host, created_at, created_by, "
                f"decision_id, revoked_at, revoked_by FROM trusted_link_hosts "
                f"WHERE mailbox=?{clause} ORDER BY created_at DESC, id DESC",
                (box,),
            )
        ]

    def list_trusted_link_hosts(self, *, include_revoked: bool = False) -> list[dict]:
        return self.list_approved_link_hosts(include_revoked=include_revoked)

    def list_approved_sister_domains(self, *, include_revoked: bool = False) -> list[dict]:
        box = self._scope().strip().lower()
        if not box or not self._has_table('trusted_sister_domains'):
            return []
        clause = "" if include_revoked else " AND revoked_at IS NULL"
        return [
            dict(r) for r in self._rows(
                f"SELECT id, mailbox, sender_domain, related_domain, created_at, created_by, "
                f"decision_id, revoked_at, revoked_by FROM trusted_sister_domains "
                f"WHERE mailbox=?{clause} ORDER BY created_at DESC, id DESC",
                (box,),
            )
        ]

    def list_trusted_sister_domains(self, *, include_revoked: bool = False) -> list[dict]:
        return self.list_approved_sister_domains(include_revoked=include_revoked)

    def revoke_trusted_link_host(self, entry_id: int, *, revoked_by: str) -> dict | None:
        box = self._scope().strip().lower()
        actor = (revoked_by or '').strip()
        if not box or not actor or int(entry_id) <= 0 or not self._has_table('trusted_link_hosts'):
            return None
        rows = self._rows(
            "SELECT id, mailbox, sender_domain, href_host FROM trusted_link_hosts "
            "WHERE id=? AND mailbox=? AND revoked_at IS NULL",
            (int(entry_id), box),
        )
        if not rows:
            return None
        row = dict(rows[0])
        now_expr = "clock_timestamp()" if hasattr(self, 'dsn') else "CURRENT_TIMESTAMP"
        self._write(
            f"UPDATE trusted_link_hosts SET revoked_at={now_expr}, revoked_by=? "
            "WHERE id=? AND mailbox=? AND revoked_at IS NULL",
            (actor[:80], int(entry_id), box),
        )
        return row

    def revoke_trusted_sister_domain(self, entry_id: int, *, revoked_by: str) -> dict | None:
        box = self._scope().strip().lower()
        actor = (revoked_by or '').strip()
        if not box or not actor or int(entry_id) <= 0 or not self._has_table('trusted_sister_domains'):
            return None
        rows = self._rows(
            "SELECT id, mailbox, sender_domain, related_domain FROM trusted_sister_domains "
            "WHERE id=? AND mailbox=? AND revoked_at IS NULL",
            (int(entry_id), box),
        )
        if not rows:
            return None
        row = dict(rows[0])
        now_expr = "clock_timestamp()" if hasattr(self, 'dsn') else "CURRENT_TIMESTAMP"
        self._write(
            f"UPDATE trusted_sister_domains SET revoked_at={now_expr}, revoked_by=? "
            "WHERE id=? AND mailbox=? AND revoked_at IS NULL",
            (actor[:80], int(entry_id), box),
        )
        return row

    def observe_payment(self, evidence, body):
        if evidence['mailbox'] != self._scope():raise ValueError('payment mailbox mismatch')
        from . import bills as _bills
        import re as _re
        for item in evidence['accounts']:
            # Zero new raw attachment text retention in payment_observations.
            # Store only normalized IBAN + optional sha256 provenance in the dedicated
            # anchor-candidate table so 1-click confirmation works identically for PDFs.
            if item.get('source') == 'received_attachment':
                if item.get('quoted'):
                    continue
                from_addr = str(evidence.get('from_addr') or '').strip()
                message_id = str(evidence.get('message_id') or '').strip()
                norm_iban = ''.join(str(item.get('iban') or '').split()).upper()
                if not from_addr or not message_id or not _bills.valid_iban(norm_iban):
                    continue
                att_meta = item.get('attachment') if isinstance(item.get('attachment'), dict) else {}
                raw_sha = str(att_meta.get('sha256') or '').strip().lower()
                sha256 = raw_sha if _re.fullmatch(r'[0-9a-f]{64}', raw_sha) else ''
                self._write(
                    'INSERT INTO payment_attachment_anchor_candidates'
                    '(mailbox,from_addr,message_id,iban,attachment_sha256,observed_at) '
                    'VALUES(?,?,?,?,?,?) ON CONFLICT(mailbox,from_addr,message_id,iban) DO NOTHING',
                    (self._scope(), from_addr, message_id, norm_iban, sha256, time.time()),
                )
                continue
            self._write('INSERT INTO payment_observations(mailbox,from_addr,message_id,iban,body,source,anchor_status,observed_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(mailbox,from_addr,message_id,iban) DO NOTHING',(self._scope(),evidence['from_addr'],evidence['message_id'],item['iban'],body,item.get('source', 'received_body'),evidence['anchor_status'],time.time()))

    def add_bill(self, message_id, payee, amount_cents, currency, due_date, invoice_no, iban, *, from_addr=''):
        self._write('INSERT INTO ledger_bills(mailbox,from_addr,message_id,payee,amount_cents,currency,due_date,invoice_no,iban,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(self._scope(),from_addr,message_id,payee,amount_cents,currency,due_date,invoice_no,iban,time.time()))

    def iban_changed(self, payee, iban, *, from_addr=''):
        if not payee or not iban or not from_addr:return False
        rows=self._rows("SELECT iban FROM ledger_bills WHERE mailbox=? AND from_addr=? AND payee=? AND iban<>'' ORDER BY created_at DESC LIMIT 5",(self._scope(),from_addr,payee))
        return bool(rows) and all(r['iban']!=iban for r in rows)

    def amount_is_outlier(self, payee, amount_cents, ratio=3.0, *, from_addr=''):
        import statistics
        if not payee or not amount_cents or not from_addr:return False
        rows=self._rows('SELECT amount_cents FROM ledger_bills WHERE mailbox=? AND from_addr=? AND payee=? AND amount_cents>0 ORDER BY created_at DESC LIMIT 6',(self._scope(),from_addr,payee))
        if len(rows)<2:return False
        median=statistics.median(r['amount_cents'] for r in rows)
        return amount_cents>ratio*median or amount_cents<median/ratio

    def record_decision_evidence(self, uid, evidence, *, escalation_id=None):
        encoded=json.dumps(evidence,ensure_ascii=False,sort_keys=True)
        self._write('UPDATE mail SET decision_evidence=? WHERE mailbox=? AND uidvalidity=? AND uid=?',
                    (encoded,self._scope(),self.uidvalidity(self._scope()),uid))
        if escalation_id is not None:
            self._write('UPDATE escalations SET decision_evidence=? WHERE mailbox=? AND id=?',
                        (encoded,self._scope(),escalation_id))

    def shape_link_history(self, sender, message_id):
        """Read scoped observations, not a brand candidate or trust override."""
        if not sender or not message_id:
            return set()
        rows = self._rows("SELECT decision_evidence FROM mail WHERE mailbox=? AND from_addr=? "
                          "AND status='classified' AND verdict='safe' AND message_id<>? "
                          "ORDER BY first_seen DESC LIMIT 64", (self._scope(), sender, message_id))
        hosts = set()
        for row in rows:
            try:
                ev = json.loads(row['decision_evidence'])
                if (ev['effective_level'] == 0 and ev['hard'] is False
                        and ev['display_risk']['auth']['dmarc'] == 'pass'
                        and isinstance(ev['shape_link_hosts'], list)):
                    hosts.update(h for h in ev['shape_link_hosts'] if isinstance(h, str))
            except (TypeError, ValueError, KeyError):
                continue
        return hosts

    def _scope(self):
        box = getattr(self, 'mailbox', '')
        if not isinstance(box, str) or not box.strip():
            raise ValueError('explicit store.mailbox required')
        return box

    def _rows(self, sql, params=()):
        if hasattr(self, 'dsn'):
            cur=self._exec(sql.replace('?', '%s'), tuple(params))
        else:
            cur=self.db.execute(sql, tuple(params))
        try: return [dict(r) for r in cur.fetchall()]
        finally: cur.close()

    def _write(self, sql, params=()):
        if hasattr(self, 'dsn'): cur=self._exec(sql.replace('?', '%s'), tuple(params))
        else: cur=self.db.execute(sql, tuple(params))
        try:return cur.rowcount
        finally:cur.close()

    def is_new(self, mailbox, uid, message_id):
        uv=self.uidvalidity(mailbox)
        if self._rows('SELECT 1 FROM mail WHERE mailbox=? AND uidvalidity=? AND uid=?',(mailbox,uv,uid)):return False
        return not (message_id and self._rows('SELECT 1 FROM mail WHERE mailbox=? AND message_id=?',(mailbox,message_id)))

    def judged_status(self, message_id):
        box=self._scope()
        if not message_id:return None
        rows=self._rows("SELECT status FROM mail WHERE mailbox=? AND message_id=? AND status<>'error' ORDER BY first_seen DESC LIMIT 1",(box,message_id))
        return rows[0]['status'] if rows else None

    def judged_delivery(self, message_id, delivery_digest):
        """A prior classification in this mailbox with the same full MIME digest."""
        if not message_id or not delivery_digest:
            return False
        rows = self._rows("SELECT decision_evidence FROM mail WHERE mailbox=? "
                          "AND message_id=? AND status='classified'", (self._scope(), message_id))
        for row in rows:
            try:
                evidence = json.loads(row['decision_evidence'])
            except (TypeError, ValueError):
                continue
            if isinstance(evidence, dict) and evidence.get('delivery_sha256') == delivery_digest:
                return True
        return False

    def correspondent(self, addr, max_age_days=30):
        rows=self._rows('SELECT sent_to,heard_from,checked_at FROM ledger_correspondents WHERE mailbox=? AND addr=?',(self._scope(),addr))
        if not rows or time.time()-rows[0]['checked_at']>max_age_days*86400:return None
        return {k:rows[0][k] for k in ('sent_to','heard_from')}

    def set_correspondent(self, addr, sent_to, heard_from):
        self._write('INSERT INTO ledger_correspondents(mailbox,addr,sent_to,heard_from,checked_at) VALUES(?,?,?,?,?) ON CONFLICT(mailbox,addr) DO UPDATE SET sent_to=excluded.sent_to,heard_from=excluded.heard_from,checked_at=excluded.checked_at',(self._scope(),addr,sent_to,heard_from,time.time()))

    def thread_level(self, message_ids, subject_key_text, from_addr, *, since_days=30,
                     exclude_message_id=None, is_reply: bool = False):
        box = self._scope()
        best = 0
        order = {'safe': 0, 'review': 1, 'suspicious': 2, 'phishing': 3}
        ids = list(message_ids or [])
        if ids:
            rows = self._rows(
                'SELECT verdict,message_id FROM mail WHERE mailbox=? AND message_id IN ('
                + ','.join('?' for _ in ids) + ')',
                (box, *ids),
            )
            best = max([order.get(r['verdict'], 0) for r in rows if r['message_id'] != exclude_message_id] or [0])
        if not best and subject_key_text and from_addr:
            rows = self._rows(
                'SELECT uidvalidity,uid,subject,verdict,message_id FROM mail '
                'WHERE mailbox=? AND from_addr=? AND first_seen>=?',
                (box, from_addr, time.time() - since_days * 86400),
            )
            min_level = 1 if is_reply else 2
            candidates = [
                r for r in rows
                if r['message_id'] != exclude_message_id
                and subject_key(r['subject'] or '') == subject_key_text
                and order.get(r['verdict'], 0) >= min_level
            ]
            if candidates:
                validated_sources: set[str] = set()
                if is_reply and any(order.get(r['verdict'], 0) == 1 for r in candidates) and hasattr(self, 'dsn'):
                    try:
                        chk = self._rows(
                            "SELECT to_regclass('decision') IS NOT NULL AS has_d, "
                            "to_regclass('decision_review_result') IS NOT NULL AS has_r"
                        )
                        if chk and chk[0].get('has_d') and chk[0].get('has_r'):
                            sids = [f"{r['uidvalidity']}:{r['uid']}" for r in candidates
                                    if r.get('uidvalidity') is not None and r.get('uid') is not None]
                            if sids:
                                vrows = self._rows(
                                    "SELECT d.source_id FROM decision d "
                                    "JOIN decision_review_result r ON r.decision_id=d.id AND r.mailbox=d.mailbox "
                                    "WHERE d.mailbox=? AND d.kind='mail' AND d.source_id IN ("
                                    + ','.join('?' for _ in sids)
                                    + ") AND r.choice IN ('review_valid', 'review_valid_anchor', 'review_valid_link_host', 'review_valid_sister_domain')",
                                    (box, *sids),
                                )
                                validated_sources = {str(vr['source_id']) for vr in vrows}
                    except Exception:
                        validated_sources = set()
                for r in candidates:
                    lvl = order.get(r['verdict'], 0)
                    if lvl == 1 and f"{r.get('uidvalidity')}:{r.get('uid')}" in validated_sources:
                        continue
                    if lvl > best:
                        best = lvl
        return best

    def thread_history(self, message_ids, subject_key_text, from_addr, *, since_days=30,
                       exclude_message_id=None, limit=5):
        """Chronological prior messages in the same thread, strictly scoped to this mailbox."""
        box = self._scope()
        found = {}
        ids = [i for i in (message_ids or ()) if i and i != exclude_message_id]
        if ids:
            rows = self._rows(
                "SELECT first_seen,from_addr,from_domain,subject,verdict,category,reasons,"
                "decision_evidence,message_id FROM mail WHERE mailbox=? AND status='classified' "
                "AND message_id IN (" + ','.join('?' for _ in ids) + ') ORDER BY first_seen ASC',
                (box, *ids),
            )
            for r in rows:
                found[r.get('message_id') or f"t:{r['first_seen']}"] = r
        if len(found) < limit and subject_key_text and from_addr:
            rows = self._rows(
                "SELECT first_seen,from_addr,from_domain,subject,verdict,category,reasons,"
                "decision_evidence,message_id FROM mail WHERE mailbox=? AND status='classified' "
                "AND from_addr=? AND first_seen>=? ORDER BY first_seen ASC",
                (box, from_addr, time.time() - since_days * 86400),
            )
            for r in rows:
                if r.get('message_id') == exclude_message_id:
                    continue
                if subject_key(r.get('subject') or '') != subject_key_text:
                    continue
                found.setdefault(r.get('message_id') or f"t:{r['first_seen']}", r)
        ordered = sorted(found.values(), key=lambda r: float(r.get('first_seen') or 0.0))[-limit:]
        history = []
        for r in ordered:
            asks = []
            try:
                ev = json.loads(r.get('decision_evidence') or '{}')
                raw_asks = ((ev.get('model_contact') or {}).get('asks_for') or {})
                asks = sorted(k for k, v in raw_asks.items() if v)
            except (TypeError, ValueError, AttributeError):
                pass
            history.append({
                'first_seen': float(r.get('first_seen') or 0.0),
                'from_addr': r.get('from_addr') or '',
                'from_domain': r.get('from_domain') or '',
                'verdict': r.get('verdict') or 'unknown',
                'category': r.get('category') or 'other',
                'asks': asks,
            })
        return history

    def own_domain_floor_stamp(self, thread_keys, *, within_s=86400.0, now=None):
        box=self._scope();keys=[k for k in thread_keys or () if k]
        if not keys:return None
        t=time.time() if now is None else float(now)
        rows=self._rows('SELECT MIN(raised_at) AS t FROM ledger_own_domain_floor WHERE mailbox=? AND raised_at>=? AND thread_key IN ('+','.join('?' for _ in keys)+')',(box,t-within_s,*keys))
        return float(rows[0]['t']) if rows and rows[0]['t'] is not None else None

    def own_domain_floor_recent(self, thread_keys, *, within_s=86400.0, now=None):
        return self.own_domain_floor_stamp(thread_keys,within_s=within_s,now=now) is not None

    def note_own_domain_floor(self, thread_keys, *, now=None, raised_at=None):
        box=self._scope();now=time.time() if now is None else float(now);stamp=now if raised_at is None else float(raised_at)
        for key in thread_keys or ():
            if key:self._write('INSERT INTO ledger_own_domain_floor(mailbox,thread_key,raised_at) VALUES(?,?,?) ON CONFLICT(mailbox,thread_key) DO UPDATE SET raised_at=CASE WHEN ledger_own_domain_floor.raised_at < ? THEN excluded.raised_at WHEN ledger_own_domain_floor.raised_at < excluded.raised_at THEN ledger_own_domain_floor.raised_at ELSE excluded.raised_at END',(box,key,stamp,now-86400))
        self._write('DELETE FROM ledger_own_domain_floor WHERE mailbox=? AND raised_at<?',(box,now-172800))

    def add_alert(self, kind, text, mailbox=''):
        self._write('INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(?,?,?,?)',(time.time(),kind,text,mailbox or self._scope()))

    def pending_alerts(self, limit=15, after=0.0, mailbox='', *, omit_decisions=False):
        omit = (" AND NOT decision_candidate AND NOT EXISTS "
                "(SELECT 1 FROM decision WHERE decision.alert_id=alerts.id)" if omit_decisions else "")
        return self._rows("SELECT * FROM alerts WHERE printed_at IS NULL AND created_at>? AND mailbox=? "
                          + omit + " ORDER BY id LIMIT ?", (after,mailbox or self._scope(),limit))




    def mark_alerts_printed(self, ids):
        if ids:self._write('UPDATE alerts SET printed_at=? WHERE mailbox=? AND id IN ('+','.join('?' for _ in ids)+')',(time.time(),self._scope(),*ids))

    def digest_mails(self, since):
        return self._rows("SELECT verdict,category,from_addr,subject,reasons FROM mail WHERE mailbox=? AND first_seen>? AND status='classified' ORDER BY first_seen DESC",(self._scope(),since))

    def digest_bills(self, since):
        # Legacy bills have no attributable mailbox: intentionally not broadcast.
        return self._rows('SELECT payee,amount_cents,currency,due_date,invoice_no FROM ledger_bills WHERE mailbox=? AND created_at>? ORDER BY created_at DESC',(self._scope(),since))

    def mail_mid(self, mailbox, addr, around, window=1800.0):
        if not mailbox:return ''
        rows=self._rows('SELECT message_id FROM mail WHERE mailbox=? AND from_addr=? AND first_seen<=? AND first_seen>=? AND message_id IS NOT NULL ORDER BY first_seen DESC LIMIT 1',(mailbox,addr,around+1,around-window))
        return (rows[0]['message_id'] or '') if rows else ''

    def ledger_mailbox(self, user_key=''):
        # Resolve only the requested exact/local key, never borrow a sole sibling mailbox.
        if not user_key:return getattr(self,'mailbox','')
        rows=self._rows('SELECT DISTINCT mailbox FROM mail')
        matches=[r['mailbox'] for r in rows if r['mailbox']==user_key or r['mailbox'].split('@',1)[0]==user_key]
        return matches[0] if len(matches)==1 else ''

    def pending_escalations(self, limit=5):
        return self._rows("SELECT * FROM escalations WHERE mailbox=? AND status='queued' ORDER BY id LIMIT ?",(self._scope(),limit))

    def escalations_queued_today(self):
        return int(self._rows('SELECT COUNT(*) AS n FROM escalations WHERE mailbox=? AND created_at>=?',(self._scope(),time.time()-86400))[0]['n'])

    def reputation_get(self, key_type, key):
        rows=self._rows('SELECT * FROM ledger_reputation WHERE mailbox=? AND key_type=? AND key=?',(self._scope(),key_type,key))
        return rows[0] if rows else None
