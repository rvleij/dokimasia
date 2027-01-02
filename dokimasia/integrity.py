"""Read-only component attestation. No container/config/mail lifecycle authority.

The legacy probe is self-contained stdlib: parse *all* import sites (including
lazy branches), resolve local origins without executing application code, hash
bytes on every check. It deliberately does not import main or start services.
"""
from __future__ import annotations
import argparse
import ast
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

VERSION = 1
STATES = ('ok', 'warning', 'degraded', 'drift', 'unproven')
IMAGE = re.compile(r'sha256:[0-9a-f]{64}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
DEFAULT_ROOT = os.environ.get('DOKIMASIA_ROOT', str(Path(__file__).resolve().parents[1]))
DEFAULT_EXPECTED = os.environ.get(
    'DOKIMASIA_EXPECTED_STATE',
    str(Path(os.environ.get('DOKIMASIA_STATE_DIR', '/state')) / 'deployment-expected.json'),
)

def modules(names):
    return ['dokimasia/'+n+'.py' for n in names.split()]

BRAND_PACKS = ['dokimasia/brands/global.json', 'dokimasia/brands/nl.json', 'dokimasia/brands/de.json', 'dokimasia/brands/fr.json']
DETECTION_PACKS = [
    'dokimasia/packs/saas_abuse_global.json',
    'dokimasia/packs/tactics_community.json',
    'dokimasia/packs/taxonomy_global.json',
    'dokimasia/packs/taxonomy_nl.json',
    'dokimasia/packs/taxonomy_de.json',
    'dokimasia/packs/taxonomy_fr.json',
]
I18N_MODULES = modules('i18n/__init__ i18n/en i18n/nl i18n/de i18n/fr i18n/localize')
TACTIC_PACKS = ['deploy/tactics/global-en.json', 'deploy/tactics/nl.json', 'deploy/tactics/fr.json']
NOTIFY_MODULES = modules('notify/__init__ notify/base notify/matrix notify/ntfy notify/webhook notify/telegram notify/none')
DAEMON = modules('__init__ instance runner service_env migrate backup_job legacy_backups decisions decision_access decision_gate decision_explanation actions attachment_text attachment_channel baseline bills brand_domains brand_candidates cards campaign_metadata detection_packs public_suffix card_intents card_effects classify llm_transport config escalation features feedback flag_investigation imap_client lane_source main policy scoped_ledger signals store taxonomy tier3_cards typed_feedback virustotal') + I18N_MODULES + ['dokimasia/schema.sql', 'dokimasia/public_suffix_list.dat', 'dokimasia/rdap_bootstrap_dns.json', *BRAND_PACKS, *DETECTION_PACKS]
SCHEDULED = ['scripts/'+n for n in ('dokimasia-healthcheck-cron.py','dokimasia-deploy-watch.py','dokimasia-auto-update.py','baseline_update.py','baseline_relation_tick.py','backfill_conversation_profiles.py','tactic_learn_tick.py','public_intel_sync.py','weekly_calibration_report.py','dokimasia-digest.py','dokimasia-silence-check.py')]
RELATION_CODE = modules('relation_live relation_projection relation_embeddings relation_facts llm_transport')
BASELINE_MIGRATION = 'deploy/sql/001-baseline.sql'
TAXONOMY_MIGRATION = 'deploy/sql/002-universal-taxonomy-intents.sql'
MULTI_DOMAIN_MIGRATION = 'deploy/sql/003-multi-domain-trust-and-cname.sql'
BEHAVIORAL_V2_MIGRATION = 'deploy/sql/004-behavioral-profiles-v2.sql'
PORTAL_V2_MIGRATION = 'deploy/sql/005-portal-v2-observability.sql'
INBOX_CATCHUP_MIGRATION = 'deploy/sql/006-inbox-catchup.sql'
ATTACHMENT_ANCHOR_MIGRATION = 'deploy/sql/007-attachment-iban-anchor-candidates.sql'
BLOCKED_REASON_MIGRATION = 'deploy/sql/008-investigator-blocked-reason.sql'
ANALYSIS_MIGRATION = 'deploy/sql/009-case-diagnostics.sql'
LINKS_MIGRATION = 'deploy/sql/010-decision-links.sql'
SENT_WATCH_DISMISSALS_MIGRATION = 'deploy/sql/011-sent-watch-dismissals.sql'
OBSERVED_IBAN_LIFECYCLE_MIGRATION = 'deploy/sql/012-observed-iban-lifecycle.sql'
ALIGNED_DKIM_ANCHOR_MIGRATION = 'deploy/sql/013-aligned-dkim-manual-anchor.sql'
RDAP_BIMI_MIGRATION = 'deploy/sql/014-rdap-no-age-and-bimi.sql'
CONCURRENCY_INDEXES_MIGRATION = 'deploy/sql/015-concurrency-and-query-indexes.sql'
UNIFIED_OUTBOX_MIGRATION = 'deploy/sql/016-unified-action-outbox.sql'
WRITE_RECOVERY_ACK_MIGRATION = 'deploy/sql/017-write-recovery-acknowledgements.sql'
RUNTIME_DB_ROLES_MIGRATION = 'deploy/sql/018-runtime-db-roles.sql'
CONVERSATION_ORIGIN_MIGRATION = 'deploy/sql/019-conversation-origin-and-provenance.sql'
FOLDER_MOVE_PROVENANCE_MIGRATION = 'deploy/sql/020-folder-move-provenance.sql'
IBAN_OBSERVED_OUTCOME_MIGRATION = 'deploy/sql/021-iban-observed-outcome.sql'
RUNTIME_DB_ROLES_DECISION_RLS_MIGRATION = 'deploy/sql/022-runtime-db-roles-decision-rls.sql'
RUNTIME_DB_ROLES_WORKER_GRANTS_MIGRATION = 'deploy/sql/023-runtime-db-roles-worker-grants.sql'
SIGNED_MAILBOX_RECOVERY_MIGRATION = 'deploy/sql/024-signed-mailbox-recovery.sql'
LEAST_PRIVILEGE_GRANTS_MIGRATION = 'deploy/sql/025-least-privilege-grants-and-backup-role.sql'
RELATION_BASELINE_MIGRATION = 'deploy/sql/026-relation-baseline-view.sql'
LIVE_RELATION_MIGRATION = 'deploy/sql/027-live-relation-worker-grants.sql'
MAILBOX_RLS_ISOLATION_MIGRATION = 'deploy/sql/028-mailbox-rls-isolation.sql'
WORKER_RELATION_FEEDBACK_GRANTS_MIGRATION = 'deploy/sql/029-worker-relation-rls-and-feedback-grants.sql'
MAILBOX_RECIPIENTS_MIGRATION = 'deploy/sql/030-mailbox-recipients-and-campaigns.sql'
RELATION_COLLECTION_MIGRATION = 'deploy/sql/031-relation-collection.sql'
QUARANTINE_MARK_QUEUE_MIGRATION = 'deploy/sql/032-quarantine-mark-queue.sql'
VT_DEFERRED_QUEUE_MIGRATION = 'deploy/sql/033-vt-deferred-queue.sql'
CONTEXT_FOLDERS_MIGRATION = 'deploy/sql/034-context-folders.sql'
PUBLIC_INTEL_URL_HASH_MIGRATION = 'deploy/sql/035-public-intel-v2-url-hashes.sql'
PORTAL_OVERVIEW_PERF_MIGRATION = 'deploy/sql/036-portal-overview-performance.sql'
FRENCH_TACTICS_MIGRATION = 'deploy/sql/037-french-tactics.sql'
PORTAL_USER_PREFS_MIGRATION = 'deploy/sql/038-portal-user-prefs.sql'
REVIEW_V3_MIGRATION = BASELINE_MIGRATION
PROFILE_MANUAL_MIGRATION = BASELINE_MIGRATION
PROFILE_ASSETS = [BASELINE_MIGRATION, TAXONOMY_MIGRATION, MULTI_DOMAIN_MIGRATION, BEHAVIORAL_V2_MIGRATION, PORTAL_V2_MIGRATION, INBOX_CATCHUP_MIGRATION, ATTACHMENT_ANCHOR_MIGRATION, BLOCKED_REASON_MIGRATION, ANALYSIS_MIGRATION, LINKS_MIGRATION, SENT_WATCH_DISMISSALS_MIGRATION, OBSERVED_IBAN_LIFECYCLE_MIGRATION, ALIGNED_DKIM_ANCHOR_MIGRATION, RDAP_BIMI_MIGRATION, CONCURRENCY_INDEXES_MIGRATION, UNIFIED_OUTBOX_MIGRATION, WRITE_RECOVERY_ACK_MIGRATION, RUNTIME_DB_ROLES_MIGRATION, CONVERSATION_ORIGIN_MIGRATION, FOLDER_MOVE_PROVENANCE_MIGRATION, IBAN_OBSERVED_OUTCOME_MIGRATION, RUNTIME_DB_ROLES_DECISION_RLS_MIGRATION, RUNTIME_DB_ROLES_WORKER_GRANTS_MIGRATION, SIGNED_MAILBOX_RECOVERY_MIGRATION, LEAST_PRIVILEGE_GRANTS_MIGRATION, RELATION_BASELINE_MIGRATION, LIVE_RELATION_MIGRATION, MAILBOX_RLS_ISOLATION_MIGRATION, WORKER_RELATION_FEEDBACK_GRANTS_MIGRATION, MAILBOX_RECIPIENTS_MIGRATION, RELATION_COLLECTION_MIGRATION, QUARANTINE_MARK_QUEUE_MIGRATION, VT_DEFERRED_QUEUE_MIGRATION, CONTEXT_FOLDERS_MIGRATION, PUBLIC_INTEL_URL_HASH_MIGRATION, PORTAL_OVERVIEW_PERF_MIGRATION, FRENCH_TACTICS_MIGRATION, PORTAL_USER_PREFS_MIGRATION]
DAEMON += modules('telemetry analysis_schema fp_domains investigation_evidence round_handoff decision_trace trace_schema intake_trace review_trace signal_trace pipeline_metrics review_metrics review_feedback profile_observation profile_learning profile_actions profile_behavior tactic_memory rdap clawback public_intel tone conversation imap_context backfill passive_intel investigator investigator_worker web_verify a2a_client sent_watch catchup worker_jobs') + PROFILE_ASSETS + RELATION_CODE + ['scripts/' + n + '.py' for n in ('baseline_update', 'baseline_harvest', 'rebuild_derived', 'backfill_conversation_profiles')]
PORTAL_ASSETS = ['dokimasia/decision-confirm.js', *PROFILE_ASSETS] + modules('attachment_channel telemetry analysis_schema fp_domains investigation_evidence decision_trace trace_schema intake_trace review_trace signal_trace pipeline_metrics review_metrics diagnostics decision_history diagnostics_pages profile_actions profile_observation portal_read portal_pages portal_charts portal_assets cluster_status admin_snapshots integrity') + RELATION_CODE
PLUMBING = sorted(set(DAEMON + NOTIFY_MODULES + modules('ops auto_update admin_controller admin_snapshots compose_isolation egress_proxy decision_notices lane_source matrix_send silence cards card_server decision_access decisions decision_csrf decision_pages decision_read tier3_cards typed_feedback watchdog healthcheck integrity release_auth deployed relation_worker') + PORTAL_ASSETS + SCHEDULED + ['deploy/public-tactics.json', *TACTIC_PACKS] + ['scripts/'+n+'.py' for n in ('baseline_harvest','rebuild_derived')]))
COMPONENTS = {
    'daemon': {'currency':'strict','files':sorted(set(DAEMON)),'entrypoints':['dokimasia/main.py', 'dokimasia/runner.py']},
    'plumbing': {'currency':'informational','files':PLUMBING,'entrypoints':['dokimasia/ops.py','dokimasia/admin_controller.py','dokimasia/egress_proxy.py','dokimasia/decision_notices.py','dokimasia/telemetry.py',*SCHEDULED]},
    'health': {'currency':'informational','files':sorted(set(modules('__init__ instance service_env healthcheck imap_client integrity watchdog admin_snapshots silence matrix_send baseline detection_packs features fp_domains taxonomy brand_domains public_suffix')+NOTIFY_MODULES+I18N_MODULES+['scripts/dokimasia-healthcheck-cron.py', 'dokimasia/public_suffix_list.dat', *BRAND_PACKS, *DETECTION_PACKS])),'entrypoints':['dokimasia/healthcheck.py','scripts/dokimasia-healthcheck-cron.py']},
    'cards': {'currency':'informational','files':sorted(set(modules('__init__ instance service_env card_server decision_access decisions decision_csrf decision_explanation decision_gate decision_pages decision_read cards tier3_cards typed_feedback lane_source baseline taxonomy store scoped_ledger campaign_metadata detection_packs public_suffix public_intel feedback features bills card_intents card_effects actions policy brand_domains brand_candidates signals review_feedback escalation classify conversation tone round_handoff')+I18N_MODULES+PORTAL_ASSETS+['dokimasia/schema.sql', 'dokimasia/public_suffix_list.dat', *BRAND_PACKS, *DETECTION_PACKS])),'entrypoints':['dokimasia/card_server.py']},
    'status': {'currency':'informational','files':sorted(set(modules('__init__ instance service_env integrity cluster_status admin_snapshots watchdog silence matrix_send baseline detection_packs features fp_domains taxonomy brand_domains public_suffix')+NOTIFY_MODULES+I18N_MODULES+['scripts/dokimasia_status.py', 'dokimasia/public_suffix_list.dat', *BRAND_PACKS, *DETECTION_PACKS])),'entrypoints':['scripts/dokimasia_status.py']},
    'watchdog': {'currency':'strict','files':sorted(set(modules('__init__ instance service_env watchdog admin_snapshots silence matrix_send baseline detection_packs features fp_domains taxonomy brand_domains public_suffix')+NOTIFY_MODULES+I18N_MODULES+['dokimasia/public_suffix_list.dat', *BRAND_PACKS, *DETECTION_PACKS])),'entrypoints':['dokimasia/watchdog.py']},
}
UNITS = {
    'daemon-primary': {'container':'dokimasia-primary','legacy_containers':('dokimasia-primary-dry',),'service':'primary','components':['daemon']},
    'ops': {'container':'dokimasia-ops','service':'ops','components':['plumbing','health']},
    'cards': {'container':'dokimasia-cards','service':'cards','components':['cards']},
    'status': {'container':'dokimasia-status','service':'status','components':['status']},
    'watchdog': {'container':'dokimasia-watchdog','service':'watchdog','components':['watchdog']},
}
EXTRACTOR_FILES = modules('__init__ bills attachment_text attachment_channel attachment_server attachment_worker')
EXTRACTOR_NAME = 'dokimasia-attachment-extractor'
EXTRACTOR_LABEL = 'org.dokimasia.extractor.source_sha'
EXTRACTOR_APPARMOR_DEFAULT = 'docker-default'
EXTRACTOR_APPARMOR_ENV = 'DOKIMASIA_EXTRACTOR_APPARMOR'
EXTRACTOR_APPARMOR_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')

# Explicit nonruntime tools: manual discovery/migration/label/replay/diagnostic
# utilities are NOT scheduler entrypoints. Do not glob them into a component:
# a new file requires a deliberate ownership or exclusion review.
NONRUNTIME = {
    'dokimasia/attachment_server.py':'separate offline extractor entrypoint, not application runtime',
    'dokimasia/attachment_worker.py':'separate offline sandbox worker, not application runtime',
    'dokimasia/discover.py':'manual IMAP discovery',
    'dokimasia/folder_scope.py':'retired expanded-folder helper',
    'dokimasia/host_upgrade.py':'operator-only host Compose Schema 2 upgrade helper (run on host or via digest-pinned image)',
    'dokimasia/init_cli.py':'interactive/CLI initial setup wizard for generating local config and .env',
    **{'scripts/'+n+'.py':'manual analysis/migration/replay, not scheduled' for n in ('embed_shapes','rebuild_relation','snapshot_signals','label_messages','tracer_known_iban','replay_false_positives','replay_gap_suite','eval_precision_recall','baseline_probe','replay_compare','compare_replay_manifests','iban_scan')},
    'scripts/measure_processing.py':'offline synthetic processing performance check',
    'scripts/export_public_release.py':'maintainer CLI to build and audit a clean public release snapshot',
    'scripts/dokimasia-expected-state.py':'operator-only expectation writer',
    'scripts/dokimasia-routing-check.py':'operator-only Matrix acceptance; no mailbox delivery',
    'scripts/dokimasia-release.py':'operator-only serialized release writer',
    'scripts/dokimasia-deploy.py':'operator-only serialized deploy writer',
    'scripts/dokimasia-upgrade-host.py':'operator-only CLI wrapper for dokimasia.host_upgrade',
    'scripts/dokimasia-restore-verify.py':'operator-only disposable PostgreSQL 3-step backup restore verifier',
    'scripts/dokimasia-feedback.py':'operator-only explicit human feedback entrypoint',
    'scripts/dokimasia-profile-report.py':'read-only operator P0 reconciliation report',
    'scripts/profile_behavior_report.py':'read-only operator Rank 4a shadow behavior calibration report',
    'scripts/seed_tactic_memory.py':'operator-only read-only tactic_memory seeding CLI',
    'scripts/export_missed_scam.py':'operator-only redacted missed-scam regression fixture exporter',
    'scripts/test_disposable_pg.py':'operator-only fast disposable --network none PG test runner',
    'scripts/dokimasia-release-train.py':'operator-only standardized release build/deploy/proof CLI',
    'scripts/verify_payment_anchors.py':'operator-only payment anchor listing and explicit approval CLI',
    'scripts/manage_trusted_domains.py':'operator-only trusted link-host and sister-domain listing and revocation CLI',
    'scripts/oss_privacy_audit.py':'CI and pre-release privacy/secrets audit scanner',
    'scripts/validate_detection_packs.py':'CI and contributor offline detection pack schema/safety validator',
    'scripts/cleanup_imap_keywords.py':'operator-only opt-in dry-run-first retired IMAP keyword cleanup CLI',
}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)

def manifest_sha(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def parse_json(text):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result: raise ValueError('duplicate JSON key')
            result[k]=v
        return result
    return json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))

def read_json(path):
    return parse_json(Path(path).read_text())

def file_manifest(root, files, missing_ok=False):
    root=Path(root).resolve(); result={}
    for name in sorted(files):
        if Path(name).is_absolute() or '..' in Path(name).parts: raise ValueError('unsafe registry path')
        p=root/name
        if not p.resolve().is_relative_to(root): raise ValueError('outside-root origin')
        try: result[name]=hashlib.sha256(p.read_bytes()).hexdigest()
        except FileNotFoundError:
            if not missing_ok: raise
            result[name]=None
    return result

# Shared verbatim with the docker-exec probe. No app import, network or writes.
PROBE_CORE = r'''
def strict_json(text):
    import json
    def pairs(items):
        result={}
        for k,v in items:
            if k in result: raise ValueError('duplicate JSON key')
            result[k]=v
        return result
    return json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))

def closure(root, entrypoints, imports_cache=None):
    import ast
    from pathlib import Path
    root=Path(root).resolve(); found=set(); queue=list(entrypoints)
    def candidate(module):
        parts=module.split('.')
        if parts[0]=='dokimasia':
            p='/'.join(parts)+'.py'
            if (root/p).exists(): return p
            pkg='/'.join(parts)+'/__init__.py'
            if (root/pkg).exists(): return pkg
            if module=='dokimasia': return 'dokimasia/__init__.py'
            # A missing local module still belongs to the closure.
            return p
        if len(parts)==1 and (root/'scripts'/(module+'.py')).exists(): return 'scripts/'+module+'.py'
        return None
    while queue:
        name=queue.pop()
        if name in found: continue
        found.add(name); path=root/name
        if not path.resolve().is_relative_to(root): raise ValueError('outside-root origin')
        if not path.exists() or not name.endswith('.py'): continue
        if imports_cache is not None and name in imports_cache:
            queue.extend(imports_cache[name])
            continue
        deps=[]
        tree=ast.parse(path.read_text(),filename=name)
        if name.startswith('dokimasia/'):
            pkg_parts=name.split('/')[:-1]
            for i in range(1,len(pkg_parts)+1):
                init='/'.join(pkg_parts[:i])+'/__init__.py'
                if init!=name and (root/init).exists(): deps.append(init)
        for node in ast.walk(tree):
            targets=[]
            if isinstance(node,ast.Import): targets=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom):
                base=node.module or ''
                if node.level:
                    pkg_parts=name.split('/')[:-1]
                    if not name.startswith('dokimasia/') or node.level>len(pkg_parts): raise ValueError('unsupported relative import')
                    anchor=pkg_parts[:len(pkg_parts)-(node.level-1)]
                    base='.'.join(anchor)+('.'+base if base else '')
                targets=[base]+[base+'.'+a.name for a in node.names if a.name!='*' and (
                    (root/((base+'.'+a.name).replace('.','/')+'.py')).exists()
                    or (root/((base+'.'+a.name).replace('.','/')+'/__init__.py')).exists()
                    or base=='dokimasia')]
            elif isinstance(node,ast.Call) and ((isinstance(node.func,ast.Attribute) and node.func.attr in ('import_module','__import__')) or (isinstance(node.func,ast.Name) and node.func.id=='__import__')):
                if not node.args or not isinstance(node.args[0],ast.Constant): raise ValueError('unresolved dynamic import')
                targets=[node.args[0].value]
            elif isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='spec_from_file_location':
                if len(node.args)<2: raise ValueError('unresolved file import')
                value=node.args[1]
                # Do not guess at arbitrary computed paths or execute loaders.
                if not (isinstance(value,ast.BinOp) and isinstance(value.op,ast.Div) and isinstance(value.left,ast.Name) and value.left.id=='APP' and isinstance(value.right,ast.Constant) and isinstance(value.right.value,str)): raise ValueError('unresolved file import')
                local=value.right.value
                if not local.startswith('scripts/') or '..' in Path(local).parts or not local.endswith('.py'): raise ValueError('unsafe file import')
                deps.append(local)
            for target in targets:
                c=candidate(target)
                if c: deps.append(c)
        if imports_cache is not None:
            imports_cache[name]=deps
        queue.extend(deps)
    return found
'''
_PROBE_NS: dict[str, object] = {}
exec(PROBE_CORE, _PROBE_NS)
runtime_closure = _PROBE_NS['closure']
PROBE = 'import sys,json,hashlib,os\nfrom pathlib import Path\n'+PROBE_CORE+r'''
p=json.loads(sys.argv[1]);root=Path(p['root']).resolve();files={};errors=[];origins={}
try:
    # Respect target interpreter's real sys.path, including PYTHONPATH. Resolve
    # specs without importing package __init__ or any application code.
    from importlib.machinery import PathFinder
    spec=PathFinder.find_spec('dokimasia',sys.path)
    if spec is None and (root/'dokimasia/__init__.py').exists(): errors.append('unresolved-package-origin')
    if spec is not None:
        origin=Path(spec.origin).resolve() if spec.origin else None
        origins['dokimasia']=str(origin)
        if origin!=root/'dokimasia/__init__.py': errors.append('outside-app-origin')
        locations=list(spec.submodule_search_locations or [])
        for name in p['files']:
            if name.startswith('dokimasia/') and name.endswith('.py') and name!='dokimasia/__init__.py':
                parts=name[:-3].split('/')
                if parts[-1]=='__init__': parts=parts[:-1]
                search=locations; child=None
                for idx in range(1,len(parts)):
                    child=PathFinder.find_spec('.'.join(parts[:idx+1]),search)
                    if child is None: break
                    search=list(child.submodule_search_locations or [])
                module='.'.join(parts)
                if child is None and (root/name).exists(): errors.append('unresolved-module-origin')
                if child:
                    origins[module]=str(Path(child.origin).resolve())
                    if Path(child.origin).resolve()!=root/name: errors.append('outside-app-origin')
    for name in p['files']:
        path=root/name
        if not path.resolve().is_relative_to(root): raise ValueError('outside-app-origin')
        try: files[name]=hashlib.sha256(path.read_bytes()).hexdigest()
        except FileNotFoundError: files[name]=None
    reached=closure(root,p['entrypoints'])
    if reached-set(p['files']): errors.append('unregistered-import')
    baked=root/'build-manifest.json'
    if not baked.resolve().is_relative_to(root): raise ValueError('outside-app-manifest')
    bundle=strict_json(baked.read_text()) if baked.exists() else None
except Exception as exc:
    errors.append(type(exc).__name__);bundle=None
print(json.dumps({'files':files,'origins':origins,'errors':sorted(set(errors)),'bundle':bundle}))
'''

def source_manifest(component, root, *, _imports_cache=None):
    spec=COMPONENTS[component]
    reached=runtime_closure(root,spec['entrypoints'],imports_cache=_imports_cache)
    if reached-set(spec['files']): raise ValueError('source unregistered-import')
    return file_manifest(root,spec['files'])

def build_manifest(root):
    components={}
    imports_cache={}
    for c in COMPONENTS:
        files=source_manifest(c,root,_imports_cache=imports_cache)
        components[c]={'files':files,'sha':manifest_sha(files)}
    return {'version':VERSION,'components':components}

def validate_bundle(bundle):
    if not isinstance(bundle,dict) or set(bundle)!= {'version','components'} or type(bundle['version']) is not int or bundle['version']!=VERSION or not isinstance(bundle['components'],dict) or set(bundle['components'])!=set(COMPONENTS): raise ValueError('invalid baked manifest')
    for c,spec in COMPONENTS.items():
        row=bundle['components'][c]
        if not isinstance(row,dict) or set(row)!= {'files','sha'} or not isinstance(row['files'],dict) or set(row['files'])!=set(spec['files']) or any(not isinstance(v,str) or not SHA.fullmatch(v) for v in row['files'].values()) or row['sha']!=manifest_sha(row['files']): raise ValueError('invalid component manifest')
    return bundle

def exit_code(state): return int(state not in ('ok','warning'))

def verdict(state, code, **extra): return dict(state=state,reasons=[dict(code=code)],**extra)

def classify(e):
    if not e.get('registered',True): return verdict('unproven','unregistered-unit')
    if e.get('error'): return verdict('unproven',e['error'])
    a=e.get('attested_sha');b=e.get('baked_sha');s=e.get('source_sha');d=e.get('declared_image_id');image=e.get('actual_image_id');x=e.get('expectation')
    if not a: return verdict('unproven','evidence-missing')
    if not s: return verdict('unproven','source-missing')
    if not d: return verdict('unproven','declaration-missing')
    if b is not None and b!=a: return verdict('drift','runtime-mismatch')
    if x:
        if x['image_id']!=image: return verdict('drift','unexpected-image')
        if x['declared_image_id']!=d: return verdict('drift','declaration-changed')
        if x.get('manifest_sha') and x['manifest_sha']!=a: return verdict('drift','expectation-content-mismatch')
    # E2 absence on legacy images is reported explicitly; the approved table
    # still compares mandatory E1/S instead of rejecting every old image.
    if x and b is None and not x.get('allow_legacy_image'): return verdict('unproven','legacy-not-authorized')
    if x:
        if a==s: return verdict('ok','expected-stale')
        return verdict('degraded','recorded-rollback',operator_reason=x['reason'])
    if a==s: return verdict('ok','declared-behind' if d!=image else 'current')
    if d!=image: return verdict('drift','deploy-not-applied' if e.get('declared_sha')==s else 'undeclared-image')
    if COMPONENTS[e['component']]['currency']=='strict': return verdict('drift','unrecorded-drift')
    return verdict('warning','source-ahead')

def audit_history(path, current):
    """Replay append-only administrative events without rewriting old pins."""
    history=Path(path).with_name('deployment-expected-history.jsonl')
    if not history.exists():
        if current: raise ValueError('active records without history')
        return [], dict(current)
    entries=[]; latest={}; effective={}; corrected=set()
    units = _active_units()
    for line in history.read_text().splitlines():
        entry=parse_json(line)
        if not isinstance(entry,dict) or entry.get('unit') not in units: raise ValueError('corrupt history')
        unit=entry['unit']
        if set(entry)=={'unit','record'}:
            validate_expectations({'version':1,'units':{unit:entry['record']}})
            if manifest_sha(entry['record']) in corrected: raise ValueError('replayed corrected record')
            latest[unit]=entry['record']; effective[unit]=entry['record']
        elif entry.get('event') in ('correction','observation'):
            fields={'unit','event','reason','evidence','recorded_by','recorded_at','identity','target_sha','hold'}
            if set(entry)!=fields or entry['hold'] is not False: raise ValueError('invalid audit event')
            for key in ('reason','evidence','recorded_by','recorded_at'):
                if not isinstance(entry[key],str) or not entry[key].strip(): raise ValueError('invalid audit field')
            if not Path(entry['evidence']).is_absolute() or dt.datetime.fromisoformat(entry['recorded_at']).tzinfo is None: raise ValueError('invalid audit provenance')
            identity=entry['identity']
            if not isinstance(identity,dict) or set(identity)!={'image_id','container_id','started_at'} or not IMAGE.fullmatch(identity['image_id']) or not SHA.fullmatch(identity['container_id']) or not identity['started_at']: raise ValueError('invalid audit identity')
            if entry['event']=='correction':
                target=entry['target_sha']
                if target in corrected or unit not in latest or manifest_sha(latest[unit])!=target: raise ValueError('invalid/duplicate correction target')
                corrected.add(target);effective.pop(unit,None)
            else:
                if entry['target_sha'] is not None or unit in effective: raise ValueError('observation cannot override a hold')
        else: raise ValueError('corrupt history')
        entries.append(entry)
    if latest!=current: raise ValueError('history/active mismatch')
    return entries,effective

def load_expectation(path):
    try: data=read_json(path)
    except FileNotFoundError: data={'version':1,'units':{}}
    except (OSError,ValueError) as exc: raise ValueError('expectation-unreadable') from exc
    current=validate_expectations(data)
    # Missing history must not silently reactivate an administratively invalid
    # original pin. Standalone expectations without their audit are unproven.
    return audit_history(path,current)[1]

def container_identity(info):
    identity={'image_id':info['Image'],'container_id':info['Id'],'started_at':info['State']['StartedAt']}
    if not IMAGE.fullmatch(identity['image_id']) or not SHA.fullmatch(identity['container_id']) or not identity['started_at'] or not info['State']['Running']: raise ValueError('invalid container identity')
    return identity

def verify_identity(transport, container, expected):
    identity=container_identity(transport.json(['inspect',container])[0])
    if identity!=expected: raise ValueError('live-identity-changed')
    return identity

def validate_expectations(data):
    if not isinstance(data,dict) or set(data)!= {'version','units'} or type(data['version']) is not int or data['version']!=VERSION or not isinstance(data['units'],dict): raise ValueError('invalid expectation schema')
    fields={'component','container','image_id','declared_image_id','manifest_sha','allow_legacy_image','reason','evidence','recorded_by','recorded_at'}
    units = _active_units()
    for unit,x in data['units'].items():
        if unit not in units or not isinstance(x,dict) or set(x)!=fields: raise ValueError('unknown unit/record fields')
        spec=units[unit]
        valid_containers = {spec['container'], *spec.get('legacy_containers', ())}
        if x['component'] not in spec['components'] or x['container'] not in valid_containers: raise ValueError('wrong component/container')
        for k in ('image_id','declared_image_id'):
            if not isinstance(x[k],str) or not IMAGE.fullmatch(x[k]): raise ValueError('invalid image id')
        if type(x['allow_legacy_image']) is not bool or (x['manifest_sha'] is None and not x['allow_legacy_image']): raise ValueError('missing pin')
        if x['manifest_sha'] is not None and (not isinstance(x['manifest_sha'],str) or not SHA.fullmatch(x['manifest_sha'])): raise ValueError('invalid manifest sha')
        for k in ('reason','evidence','recorded_by','recorded_at'):
            if not isinstance(x[k],str) or not x[k].strip(): raise ValueError('empty record field')
        if not Path(x['evidence']).is_absolute(): raise ValueError('evidence must be absolute')
        try:
            if dt.datetime.fromisoformat(x['recorded_at']).tzinfo is None: raise ValueError('naive timestamp')
        except (ValueError,TypeError) as exc: raise ValueError('invalid record timestamp') from exc
    return data['units']

# Minimal image-only YAML subset; never expand env, anchors, tags or env_file.
# Unknown non-image service fields are ignored, not interpreted.
def read_declarations(paths):
    result={}
    for path in paths:
        path=Path(path)
        if path.suffix=='.json':
            data=read_json(path)
            if not isinstance(data,dict) or not isinstance(data.get('services'),dict): raise ValueError('invalid override')
            updates={}
            for service,row in data['services'].items():
                if not isinstance(row,dict): raise ValueError('invalid override service')
                if 'image' in row: updates[service]=row['image']
        else:
            updates={};service=None;services=False;seen=set()
            for raw in path.read_text().splitlines():
                line=raw.split(' #',1)[0].rstrip()
                if not line.strip() or line.lstrip().startswith('#'): continue
                if '\t' in line or re.search(r'(^|\s)[&*!]|<<:',line): raise ValueError('unsupported YAML')
                if not line.startswith(' '):
                    services=line=='services:';service=None
                    if line.startswith('services:') and not services: raise ValueError('inline services unsupported')
                    continue
                if not services: continue
                match=re.fullmatch(r'  ([a-zA-Z0-9_-]+):',line)
                if match:
                    service=match[1]
                    if service in seen: raise ValueError('duplicate service')
                    seen.add(service);continue
                if re.match(r'\s+image\s*:',line):
                    if not service or not line.startswith('    image:') or service in updates: raise ValueError('ambiguous image')
                    value=line.split(':',1)[1].strip()
                    if value[:1] in ('"',"'"):
                        if len(value)<2 or value[-1]!=value[0]: raise ValueError('unterminated image')
                        value=value[1:-1]
                    updates[service]=value
            if not seen or not updates: raise ValueError('missing service declarations')
        for service,value in updates.items():
            if not isinstance(value,str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_./:@-]*',value): raise ValueError('unsupported image reference')
        result.update(updates)
    if not result: raise ValueError('missing declarations')
    return result

class Docker:
    def json(self,args):
        run=subprocess.run(['docker',*args],capture_output=True,text=True,timeout=20,check=True)
        if args[0]=='ps': return [line for line in run.stdout.splitlines() if line]
        return parse_json(run.stdout)

def declaration_paths(root, info):
    labels=info.get('Config',{}).get('Labels') or {}
    files=labels.get('com.docker.compose.project.config_files')
    if not files: raise ValueError('compose-paths-unresolved')
    paths=[]
    for raw in files.split(','):
        p=Path(raw)
        if not p.is_absolute():
            wd=labels.get('com.docker.compose.project.working_dir')
            if not wd: raise ValueError('compose-working-dir-unresolved')
            p=Path(wd)/p
        # No arbitrary override discovery or glob guesses: Docker's config_files
        # is the active declaration, including rollback-robin.json when active.
        paths.append(p)
    return paths

def baked_sha(image_info,bundle,component):
    labels=image_info.get('Config',{}).get('Labels') or {}
    any_labels=any(k.startswith('org.dokimasia.manifest.') or k=='org.dokimasia.build.manifest_sha' for k in labels)
    if bundle is None and not any_labels: return None
    validate_bundle(bundle)
    if labels.get('org.dokimasia.build.manifest_sha')!=manifest_sha(bundle): raise ValueError('baked-label-mismatch')
    for c in COMPONENTS:
        if labels.get('org.dokimasia.manifest.'+c)!=bundle['components'][c]['sha']: raise ValueError('baked-label-mismatch')
    return bundle['components'][component]['sha']

def collect_unit(unit,root,transport):
    spec=_active_units().get(unit)
    if spec is None and unit=='admin':
        spec={'container':'dokimasia-admin','service':'admin','components':['plumbing']}
    elif spec is None and unit=='egress-proxy':
        spec={'container':'dokimasia-egress-proxy','service':'egress-proxy','components':['plumbing']}
    if spec is None:
        raise KeyError(unit)
    info=transport.json(['inspect',spec['container']])[0]
    if not info['State']['Running']: raise ValueError('container-not-running')
    identity=container_identity(info)
    image=identity['image_id']
    if not IMAGE.fullmatch(image): raise ValueError('invalid-runtime-image')
    declaration=read_declarations(declaration_paths(root,info))
    reference=declaration.get(spec['service'])
    if reference is None: raise ValueError('declaration-missing')
    declared=transport.json(['image','inspect',reference])[0]
    own=transport.json(['image','inspect',image])[0]
    if not isinstance(declared.get('Id'),str) or not IMAGE.fullmatch(declared['Id']) or own.get('Id')!=image: raise ValueError('invalid-image-evidence')
    rows={}
    for component in spec['components']:
        c=COMPONENTS[component]
        payload={'root':'/app','files':c['files'],'entrypoints':c['entrypoints']}
        # No -I: hiding PYTHONPATH would hide precisely the shadowing we attest.
        runtime=transport.json(['exec',identity['container_id'],'python','-c',PROBE,canonical(payload)])
        if runtime.get('errors'): raise ValueError('attestation-'+','.join(runtime['errors']))
        files=runtime['files']
        if set(files)!=set(c['files']) or any(v is not None and (not isinstance(v,str) or not SHA.fullmatch(v)) for v in files.values()): raise ValueError('invalid-attestation')
        try: source=source_manifest(component,root)
        except FileNotFoundError as exc: raise ValueError('source-missing') from exc
        except PermissionError as exc: raise ValueError('source-unreadable') from exc
        baked=baked_sha(own,runtime.get('bundle'),component)
        # C only needs the immutable image label (never accepts it as E2).
        dl=declared.get('Config',{}).get('Labels') or {}
        cs=dl.get('org.dokimasia.manifest.'+component)
        if cs is not None and not SHA.fullmatch(cs): raise ValueError('invalid-declared-manifest')
        rows[component]={'attachment_required': 'DOKIMASIA_ATTACHMENT_EXTRACTION=1' in info.get('Config', {}).get('Env', []), 'component':component,'actual_image_id':image,'declared_image_id':declared['Id'],'attested_sha':manifest_sha(files),'baked_sha':baked,'source_sha':manifest_sha(source),'declared_sha':cs,'files':len(files),'missing':sum(v is None for v in files.values()),'different':sum(files[k]!=source[k] for k in files),'legacy_limitation':baked is None}
    verify_identity(transport,spec['container'],identity)
    return rows

def expected_extractor_apparmor(env=None):
    from . import instance as _instance
    environ = os.environ if env is None else env
    profile = ''
    if _instance.has_explicit_instance(env=environ):
        inst = _instance.current_instance(env=environ)
        if getattr(inst, 'extractor_apparmor_explicit', False):
            profile = inst.features.extractor_apparmor
    if not profile:
        profile = str(environ.get(EXTRACTOR_APPARMOR_ENV, '') or '').strip()
    if not profile:
        profile = EXTRACTOR_APPARMOR_DEFAULT
    if not EXTRACTOR_APPARMOR_RE.fullmatch(profile):
        raise ValueError('extractor-apparmor-policy-invalid')
    return profile


def collect_extractor(root, transport):
    """Optional separate image, mandatory when any daemon opts in; never ignored.

    Attest source/import origins, immutable declared image, bounded sandbox policy
    and health. AppArmor is configuration evidence, not a claim of effective LSM.
    Does not join the eight-unit uniform application image lane.
    """
    expected_apparmor = expected_extractor_apparmor()
    info = transport.json(['inspect', EXTRACTOR_NAME])[0]
    identity = container_identity(info)
    if info.get('RestartCount') != 0 or info['State'].get('Health', {}).get('Status') != 'healthy':
        raise ValueError('extractor-not-healthy')
    declaration = read_declarations(declaration_paths(root, info))
    reference = declaration.get('attachment-extractor')
    if not reference:
        raise ValueError('extractor-declaration-missing')
    declared = transport.json(['image', 'inspect', reference])[0]
    image = transport.json(['image', 'inspect', identity['image_id']])[0]
    if declared['Id'] != identity['image_id'] or image['Id'] != identity['image_id']:
        raise ValueError('extractor-image-mismatch')
    if runtime_closure(root, ['dokimasia/attachment_server.py', 'dokimasia/attachment_worker.py']) - set(EXTRACTOR_FILES):
        raise ValueError('extractor-source-unregistered-import')
    source = file_manifest(root, EXTRACTOR_FILES)
    probe = transport.json(['exec', identity['container_id'], 'python', '-c', PROBE,
                            canonical({'root': '/app', 'files': EXTRACTOR_FILES,
                                       'entrypoints': ['dokimasia/attachment_server.py', 'dokimasia/attachment_worker.py']})])
    if probe.get('errors') or probe.get('files') != source:
        raise ValueError('extractor-runtime-mismatch')
    if image.get('Config', {}).get('Labels', {}).get(EXTRACTOR_LABEL) != manifest_sha(source):
        raise ValueError('extractor-baked-label-mismatch')
    h = info['HostConfig']
    if (info['Config'].get('User') != '10001:10001' or h.get('Privileged') or h.get('CapAdd')
            or h.get('CapDrop') != ['ALL'] or not h.get('ReadonlyRootfs') or not h.get('Init')
            or h.get('NetworkMode') != 'none' or h.get('PidsLimit') != 32
            or h.get('Memory') != 512 * 1024 * 1024 or h.get('MemorySwap') != h.get('Memory')
            or h.get('NanoCpus') != 1000000000):
        raise ValueError('extractor-boundary-mismatch')
    if (h.get('Tmpfs') != {'/tmp': 'rw,noexec,nosuid,nodev,size=64m'}
            or h.get('LogConfig', {}).get('Type') != 'none'):
        raise ValueError('extractor-storage-mismatch')
    opts = h.get('SecurityOpt') or []
    profiles = [s.split('=', 1)[1] for s in opts if isinstance(s, str) and s.startswith('seccomp=')]
    apparmor_opts = [
        s for s in opts
        if isinstance(s, str) and s in (f'apparmor={expected_apparmor}', f'apparmor:{expected_apparmor}')
    ]
    if ('no-new-privileges:true' not in opts or len(apparmor_opts) != 1
            or len(opts) != 3 or len(profiles) != 1
            or parse_json(profiles[0]) != read_json(Path(root) / 'deploy/seccomp-extractor.json')):
        raise ValueError('extractor-seccomp-mismatch')
    mounts = info.get('Mounts', [])
    if (len(mounts) != 1 or mounts[0].get('Type') != 'volume'
            or mounts[0].get('Destination') != '/run/dokimasia-extractor'
            or mounts[0].get('Name') != 'dokimasia_attachment-channel' or not mounts[0].get('RW')):
        raise ValueError('extractor-mount-mismatch')
    volume = transport.json(['volume', 'inspect', mounts[0]['Name']])[0]
    vol_opts = volume.get('Options') or {}
    valid_tmpfs_o = {'size=1m,uid=10001,gid=10001,mode=0770', 'size=1m,mode=1777'}
    if (volume.get('Driver') != 'local'
            or set(vol_opts.keys()) != {'type', 'device', 'o'}
            or vol_opts.get('type') != 'tmpfs'
            or vol_opts.get('device') != 'tmpfs'
            or vol_opts.get('o') not in valid_tmpfs_o):
        raise ValueError('extractor-channel-not-volatile')
    verify_identity(transport, EXTRACTOR_NAME, identity)
    return verdict('ok', 'current', container=EXTRACTOR_NAME, components={},
                   evidence={'identity': identity, 'source_sha': manifest_sha(source), 'files': len(source),
                             'sandbox_policy_matches': True, 'channel_volatile': True,
                             'apparmor_profile': expected_apparmor})


def enforce_uniformity(result):
    # Single application release lane: a partial/forgotten upgrade is red even
    # if both images independently match their component source. PG is not a unit.
    images={row.get('image_id') for row in result['units'].values() if row.get('image_id')}
    if len(images)>1:
        for row in result['units'].values():
            for v in row['components'].values():
                v['reasons'].append({'code':'release-image-mismatch'})
                v['state']=worst([v['state'],'drift'])
            if row['components']:row['state']=worst(v['state'] for v in row['components'].values())
    return result

def worst(states): return max(states,key=STATES.index,default='ok')

def _active_units():
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        daemons = {
            'daemon-' + u: {'container': 'dokimasia-' + u, 'legacy_containers': ('dokimasia-' + u + '-dry',),
                            'service': u, 'components': ['daemon']}
            for u in inst.mailbox_labels
        }
        return {
            **daemons,
            'ops': {'container': 'dokimasia-ops', 'service': 'ops', 'components': ['plumbing', 'health']},
            'cards': {'container': 'dokimasia-cards', 'service': 'cards', 'components': ['cards']},
            'status': {'container': 'dokimasia-status', 'service': 'status', 'components': ['status']},
            'watchdog': {'container': 'dokimasia-watchdog', 'service': 'watchdog', 'components': ['watchdog']},
        }
    return UNITS


def check(root=None,expected=None,unit=None,transport=None):
    root=Path(root or os.environ.get('DOKIMASIA_HEALTH_SOURCE_ROOT',DEFAULT_ROOT));expected=expected or os.environ.get('DOKIMASIA_INTEGRITY_EXPECTED_STATE',os.environ.get('DOKIMASIA_EXPECTED_STATE',DEFAULT_EXPECTED));transport=transport or Docker()
    units = _active_units()
    result={'version':VERSION,'generated_at':time.time(),'units':{}}
    try: expectations=load_expectation(expected);record_error=None
    except (OSError,ValueError): expectations={};record_error='expectation-invalid'
    selected=[unit] if unit else list(units)
    if unit == 'admin' and 'admin' not in units:
        units = dict(units)
        units['admin'] = {'container': 'dokimasia-admin', 'service': 'admin', 'components': ['plumbing']}
    elif unit == 'egress-proxy' and 'egress-proxy' not in units:
        units = dict(units)
        units['egress-proxy'] = {'container': 'dokimasia-egress-proxy', 'service': 'egress-proxy', 'components': ['plumbing']}
    if any(u not in units for u in selected): raise ValueError('unknown requested unit')
    running = []
    attachment_required = False
    try:
        running=transport.json(['ps','--filter','name=dokimasia-','--format','{{.Names}}'])
        ignored=set(filter(None,os.environ.get('DOKIMASIA_INTEGRITY_IGNORE','').split(',')))
        known={u['container'] for u in units.values()} | {'dokimasia-postgres', EXTRACTOR_NAME, 'dokimasia-admin', 'dokimasia-egress-proxy'}
        if 'dokimasia-admin' in running and 'admin' not in units:
            units = dict(units)
            units['admin'] = {'container': 'dokimasia-admin', 'service': 'admin', 'components': ['plumbing']}
            if not unit:
                selected = [*selected, 'admin']
        if 'dokimasia-egress-proxy' in running and 'egress-proxy' not in units:
            units = dict(units)
            units['egress-proxy'] = {'container': 'dokimasia-egress-proxy', 'service': 'egress-proxy', 'components': ['plumbing']}
            if not unit:
                selected = [*selected, 'egress-proxy']
        for name in running:
            if name.startswith('dokimasia-') and name not in known|ignored: result['units'][name]=verdict('unproven','unregistered-unit',container=name,components={})
    except Exception: result['units']['discovery']=verdict('unproven','discovery-failed',components={})
    for u in selected:
        spec=units[u];components={};image=None;declared=None
        try:
            if record_error: raise ValueError(record_error)
            evidence=collect_unit(u,root,transport)
            attachment_required = attachment_required or any(e.get('attachment_required') for e in evidence.values())
            for c,e in evidence.items():
                x=expectations.get(u)
                if x and x['component']!=c: x=None
                v=classify(dict(e,expectation=x));v['evidence']=e
                if x: v['expectation']=x
                components[c]=v;image=e['actual_image_id'];declared=e['declared_image_id']
        except Exception as exc:
            reason=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
            components={c:verdict('unproven',reason) for c in spec['components']}
        result['units'][u]={'container':spec['container'],'image_id':image,'declared_image_id':declared,'state':worst(v['state'] for v in components.values()),'components':components}
    if EXTRACTOR_NAME in running or attachment_required:
        try:
            result['units']['attachment-extractor'] = collect_extractor(root, transport)
        except Exception as exc:
            result['units']['attachment-extractor'] = verdict('unproven', str(exc) if isinstance(exc, ValueError) else type(exc).__name__,
                                                            container=EXTRACTOR_NAME, components={})
    enforce_uniformity(result)
    result['verdict']=worst(v['state'] for v in result['units'].values())
    return result

def atomic_json(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as stream:
            stream.write(canonical(data)+'\n');stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
        directory=os.open(path.parent,os.O_RDONLY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def report_path(): return Path(os.environ.get('DOKIMASIA_OPS_STATE','/state'))/'integrity.json'

def validate_report_data(data,now=None):
    if not isinstance(data,dict) or data.get('verdict') not in STATES or not isinstance(data.get('units'),dict) or type(data.get('generated_at')) not in (float,int) or not math.isfinite(data['generated_at']): raise ValueError('bad report')
    def valid_verdict(row):
        if not isinstance(row,dict) or row.get('state') not in STATES: return False
        reasons=row.get('reasons')
        return isinstance(reasons,list) and bool(reasons) and all(isinstance(r,dict) and isinstance(r.get('code'),str) and r['code'] for r in reasons)
    for row in data['units'].values():
        if not isinstance(row,dict) or row.get('state') not in STATES or not isinstance(row.get('components'),dict): raise ValueError('bad unit')
        if row['components']:
            if any(c not in COMPONENTS or not valid_verdict(v) for c,v in row['components'].items()) or row['state']!=worst(v['state'] for v in row['components'].values()): raise ValueError('bad component verdict')
        elif not valid_verdict(row): raise ValueError('bad unit verdict')
    if data['verdict']!=worst(v['state'] for v in data['units'].values()): raise ValueError('bad aggregate')
    age=(time.time() if now is None else now)-data['generated_at']
    return dict(data,stale=age>1800 or age< -60)

def read_report(path=None,now=None):
    try:
        data=read_json(path or report_path())
        return validate_report_data(data,now=now)
    except (OSError,ValueError,TypeError): return {'verdict':'unproven','units':{},'stale':True,'reasons':[{'code':'report-missing-or-corrupt'}]}

def read_admin_report(pub_dir=None,now=None):
    """Read and validate `admin-integrity.json` from `dokimasia_admin_pub` (fail-closed)."""
    from . import admin_snapshots as _admin_snapshots
    ts = time.time() if now is None else float(now)
    snap, stale, reason = _admin_snapshots.read_admin_snapshot('admin-integrity.json', pub_dir=pub_dir, now=ts)
    if stale or not isinstance(snap, dict):
        code = reason or 'admin_snapshot_stale'
        return {'version':VERSION,'verdict':'unproven','units':{'admin':verdict('unproven',code,container='dokimasia-admin',components={})},'stale':True,'generated_at':ts,'reasons':[{'code':code}]}, True, code
    raw_report = snap.get('report')
    try:
        validated = validate_report_data(raw_report, now=ts)
    except (ValueError, TypeError):
        code = 'admin_snapshot_malformed'
        return {'version':VERSION,'verdict':'unproven','units':{'admin':verdict('unproven',code,container='dokimasia-admin',components={})},'stale':True,'generated_at':ts,'reasons':[{'code':code}]}, True, code
    if validated.get('stale'):
        code = 'admin_snapshot_stale'
        return {'version':VERSION,'verdict':'unproven','units':{'admin':verdict('unproven',code,container='dokimasia-admin',components={})},'stale':True,'generated_at':ts,'reasons':[{'code':code}]}, True, code
    return validated, False, None

def read_effective_report(path=None,pub_dir=None,now=None):
    """Return the freshest valid integrity report, failing closed on stale/malformed admin snapshots."""
    ts = time.time() if now is None else float(now)
    local = read_report(path=path, now=ts)
    use_pub = pub_dir is not None or bool(os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip())
    if not use_pub:
        return local
    admin_rep, admin_stale, admin_reason = read_admin_report(pub_dir=pub_dir, now=ts)
    if admin_stale:
        if admin_reason == 'admin_snapshot_missing':
            return local
        return admin_rep
    local_valid = bool(local.get('units') or local.get('verdict') != 'unproven') and not local.get('stale')
    if not local_valid:
        return admin_rep
    if float(admin_rep.get('generated_at') or 0) >= float(local.get('generated_at') or 0):
        return admin_rep
    return local

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    build=sub.add_parser('build');build.add_argument('--root',default='/app');build.add_argument('--out',required=True)
    att=sub.add_parser('attest');att.add_argument('--component',choices=COMPONENTS,required=True);att.add_argument('--json',action='store_true')
    chk=sub.add_parser('check');chk.add_argument('--unit',choices=_active_units());chk.add_argument('--dry-run',action='store_true');chk.add_argument('--json',action='store_true');chk.add_argument('--root');chk.add_argument('--expected')
    show=sub.add_parser('show');show.add_argument('--json',action='store_true')
    args=p.parse_args(argv)
    if args.cmd=='build':
        bundle=build_manifest(args.root);atomic_json(args.out,bundle);print(canonical(bundle));return 0
    if args.cmd=='attest':
        c=COMPONENTS[args.component]
        proc=subprocess.run([sys.executable,'-c',PROBE,canonical({'root':'/app','files':c['files'],'entrypoints':c['entrypoints']})],capture_output=True,text=True,check=True)
        print(proc.stdout.strip());return int(bool(json.loads(proc.stdout)['errors']))
    if args.cmd=='show': result=read_report()
    else:
        result=check(args.root,args.expected,args.unit)
        if not args.dry_run: atomic_json(report_path(),result)
    print(canonical(result));return exit_code(result['verdict'])

if __name__=='__main__':sys.exit(main())
