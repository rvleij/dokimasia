#!/usr/bin/env python3
"""Apply an explicit human tier-3 answer to the live PG incident, never 'last'.

    dokimasia-feedback.py --case 95 --verdict 2 --dry-run
    dokimasia-feedback.py --message-id '<exact-id>' --verdict 3

1 spam; 2 existing human contact trust; 3 questions/review. No config edits.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import sys
import tomllib
from contextlib import closing

# Repository script or explicitly deployed host entrypoint.
_repo = Path(__file__).resolve().parents[1]
if not (_repo / 'dokimasia' / '__init__.py').is_file():
    _repo = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_repo))
CONFIG = Path(os.environ.get('DOKIMASIA_FEEDBACK_CONFIG', '/config/mailboxes/primary.toml'))


def main():
    ap = argparse.ArgumentParser(description='Verwerk een expliciet zaakgebonden menselijk tier-3 antwoord.')
    ap.add_argument('--case', type=int)
    ap.add_argument('--message-id')
    ap.add_argument('--last', action='store_true', help='geweigerd: expliciete zaakbinding verplicht')
    ap.add_argument('--user', default='primary')
    ap.add_argument('--verdict', required=True, choices=['1','2','3'], help='1 spam; 2 legitiem/menselijk vertrouwen; 3 vragen')
    ap.add_argument('--note', default='')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()
    if args.last or (args.case is None and args.message_id is None):
        ap.error('--last is onveilig en geweigerd; geef --case <id> en/of --message-id <exact-id>')
    from dokimasia.decision_gate import lease
    from dokimasia.lane_source import mailbox_route, open_feedback_ledger
    from dokimasia.typed_feedback import apply
    import psycopg2
    try:
        mailbox, _ = mailbox_route(args.user)
        cfg = tomllib.loads(CONFIG.read_text())
        if cfg.get('imap', {}).get('mailbox') != mailbox:
            raise ValueError('config/mailbox komt niet overeen met --user; niets verwerkt')
        with closing(open_feedback_ledger(readonly=True)) as gate, lease(gate) as rollout:
            if not rollout.legacy and not args.dry_run:
                raise ValueError('legacy antwoorden zijn gesloten; gebruik de beslisinbox')
            result = apply(mailbox=mailbox, choice=args.verdict,
                           reputation_path=cfg.get('escalation', {}).get('reputation_path',''),
                           case=args.case, message_id=args.message_id, note=args.note, dry_run=args.dry_run)
    except (ValueError, RuntimeError, OSError, psycopg2.Error) as exc:
        print(f'NIET VOLTOOID: {exc}. Bij een schrijffout: herhaal exact dezelfde opdracht; de PG-receipt voorkomt dubbele toepassing.', file=sys.stderr)
        return 1
    row = result['row']
    print(f"zaak {row['id']}: {row['from_addr']} — {(row.get('subject') or '')[:60]}")
    print(f"oordeel: {result['label']}")
    if result['already']:
        print(f"al verwerkt om {result['already']}")
    else:
        print('PG: ' + ('zou uitsluitend deze zaak + afzender/campagne-reputatie bijwerken' if args.dry_run else 'zaak + afzender/campagne-reputatie verwerkt'))
        if args.verdict == '2':
            print("contact: " + ('zou schrijven ' if args.dry_run else 'geschreven ') + "kind='vertrouwd', kind_source='human' (mailboxgebonden)")
    print('reputation: ' + ('zou incidentgebonden JSONL schrijven' if args.dry_run else 'incidentgebonden JSONL bevestigd'))
    print('daemon: geen herstart; PG wordt in eigen cyclus gelezen')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
