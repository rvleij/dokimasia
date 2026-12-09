#!/usr/bin/env python3
"""Explicit Matrix-only routing acceptance. Never send fixtures to a mailbox owner.

No mail/database access; no alert rows or stamps. Default validates without sending.
"""
import argparse
import pathlib
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from dokimasia import matrix_send as matrix


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--send', action='store_true', help='deliver explicitly labelled acceptance to the configured operator')
    ap.add_argument('--key', default='operator-routing-acceptance-v1', help='stable retry key')
    args = ap.parse_args(argv)
    text = ('TEST Dokimasia rollout — synthetic routing check. '
            'Mailbox: member@example.com. Recipient: operator. Not a real email.')
    target = matrix.delivery_target('member', text, {'synthetic': True})
    print(f'synthetic mailbox=member recipient={target} (operator-only)')
    if args.send:
        print(matrix.send_to(target, text, synthetic=True, txn_key=args.key))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
