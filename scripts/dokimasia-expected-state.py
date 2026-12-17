#!/usr/bin/env python3
"""Explicit operator audit; never deploys or writes mailbox configuration.

record pins a planned rollback. correct marks an existing pin administratively
invalid; observe records measured truth without creating a hold. Both audit
events only append history: the original deployment-expected.json stays intact.
Every write requires the image and container IDs shown by the operator preview.
"""
from __future__ import annotations
import argparse
import datetime as dt
import fcntl
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dokimasia import integrity as i


def record(args, transport=None):
    path=Path(args.expected); transport=transport or i.Docker()
    evidence=Path(args.evidence).resolve(strict=True)
    if not args.reason.strip() or not args.recorded_by.strip():raise ValueError('reason and recorded-by required')
    spec=i._active_units()[args.unit];component=args.component or spec['components'][0]
    if component not in spec['components']:raise ValueError('wrong component')
    # Validate and compare explicit caller intent BEFORE any attestation or write.
    if not i.IMAGE.fullmatch(args.expect_image_id) or not i.SHA.fullmatch(args.expect_container_id):raise ValueError('invalid expected identity')
    identity=i.container_identity(transport.json(['inspect',spec['container']])[0])
    if identity['image_id']!=args.expect_image_id or identity['container_id']!=args.expect_container_id:raise ValueError('live-identity-changed')
    current=i.validate_expectations(i.read_json(path)) if path.exists() else {}
    entries,effective=i.audit_history(path,current)
    rows=i.collect_unit(args.unit,args.root,transport);row=rows[component]
    if row['actual_image_id']!=identity['image_id']:raise ValueError('live-identity-changed')
    now=dt.datetime.now(dt.timezone.utc).isoformat()
    action=args.cmd
    payload=None
    if action=='record':
        if args.unit in effective and not args.supersede:raise ValueError('existing record requires --supersede')
        if row['baked_sha'] is None and not args.allow_legacy_image:raise ValueError('legacy image requires explicit --allow-legacy-image')
        x={'component':component,'container':spec['container'],'image_id':row['actual_image_id'],'declared_image_id':row['declared_image_id'],'manifest_sha':row['attested_sha'],'allow_legacy_image':args.allow_legacy_image,'reason':args.reason.strip(),'evidence':str(evidence),'recorded_by':args.recorded_by.strip(),'recorded_at':now}
        payload={'version':1,'units':dict(current,**{args.unit:x})};i.validate_expectations(payload)
        event={'unit':args.unit,'record':x}
    else:
        target=args.target_sha if action=='correct' else None
        if action=='correct':
            if args.unit not in effective or i.manifest_sha(effective[args.unit])!=target:raise ValueError('invalid/duplicate correction target')
        elif args.unit in effective:raise ValueError('observation cannot override a hold')
        event={'unit':args.unit,'event':'correction' if action=='correct' else 'observation','identity':identity,'target_sha':target,'hold':False,'reason':args.reason.strip(),'evidence':str(evidence),'recorded_by':args.recorded_by.strip(),'recorded_at':now}
        # One current-truth observation for a given identity, even after retry.
        if any(e.get('event')==event['event'] and e.get('unit')==args.unit and e.get('identity')==identity and e.get('target_sha')==target for e in entries):raise ValueError('duplicate audit event')
        x=event
    # Catch replacement/restart during evidence collection, not just A -> B
    # between preview and apply. Compare ID + image + start timestamp.
    i.verify_identity(transport,spec['container'],identity)
    if args.dry_run:return {'dry_run':True,'record':x,'identity':identity}
    history=path.with_name('deployment-expected-history.jsonl')
    with history.open('a',encoding='utf-8') as stream:
        os.chmod(history,0o600)
        stream.write(i.canonical(event)+'\n');stream.flush();os.fsync(stream.fileno())
    if payload is not None:i.atomic_json(path,payload)
    i.audit_history(path,payload['units'] if payload else current)
    return {'dry_run':False,'record':x,'history':str(history),'identity':identity}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--expected',default=os.environ.get('DOKIMASIA_INTEGRITY_EXPECTED_STATE',os.environ.get('DOKIMASIA_EXPECTED_STATE',i.DEFAULT_EXPECTED)))
    p.add_argument('--root',default=os.environ.get('DOKIMASIA_HEALTH_SOURCE_ROOT',i.DEFAULT_ROOT))
    sub=p.add_subparsers(dest='cmd',required=True)
    active_units = i._active_units()
    for cmd in ('record','correct','observe'):
        rec=sub.add_parser(cmd);rec.add_argument('--unit',choices=active_units,required=True);rec.add_argument('--component',choices=i.COMPONENTS)
        rec.add_argument('--reason',required=True);rec.add_argument('--evidence',required=True);rec.add_argument('--recorded-by',required=True)
        rec.add_argument('--expect-image-id',required=True);rec.add_argument('--expect-container-id',required=True)
        rec.add_argument('--supersede',action='store_true');rec.add_argument('--allow-legacy-image',action='store_true');rec.add_argument('--dry-run',action='store_true')
        if cmd=='correct':rec.add_argument('--target-sha',required=True)
    sub.add_parser('list');sub.add_parser('history');show=sub.add_parser('show');show.add_argument('--unit',choices=active_units,required=True)
    args=p.parse_args(argv)
    try:
        if args.cmd in ('list','show','history'):
            rows=i.load_expectation(args.expected)
            out=rows if args.cmd=='list' else rows.get(args.unit) if args.cmd=='show' else i.audit_history(args.expected,i.validate_expectations(i.read_json(args.expected)))[0]
        elif args.dry_run:out=record(args) # No lock, mkdir or other writes.
        else:
            # Same lock as deployment supervisor AND operator cutovers. Require
            # an existing lock so a rejected stale apply creates no filesystem
            # objects. All authorized lifecycle operations hold this lock too.
            deploy_lock=Path(os.environ.get('DOKIMASIA_DEPLOY_LOCK', str(Path(os.environ.get('DOKIMASIA_STATE_DIR', '/state')) / 'deploy/watch.lock')))
            with deploy_lock.open('r+') as gate:
                fcntl.flock(gate,fcntl.LOCK_EX)
                identity=i.container_identity(i.Docker().json(['inspect',i._active_units()[args.unit]['container']])[0])
                if identity['image_id']!=args.expect_image_id or identity['container_id']!=args.expect_container_id:raise ValueError('live-identity-changed')
                path=Path(args.expected);path.parent.mkdir(parents=True,exist_ok=True)
                with path.with_suffix('.lock').open('a') as lock:
                    fcntl.flock(lock,fcntl.LOCK_EX);out=record(args)
        print(i.canonical(out));return 0
    except Exception as exc:
        print('expected-state refused: '+type(exc).__name__+': '+str(exc),file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
