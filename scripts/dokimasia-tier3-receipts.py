#!/usr/bin/env python3
"""Host-only recurring no_agent bridge; schedule every 5m with deliver=local.

Install in Jane's existing profile scripts directory, with dokimasia importable.
Does NOT install jobs, open Matrix clients, send stdout receipts, or change config.
Only cron.delivery_queue's gateway drain performs delivery. Do not schedule this
script with a chat target: its only stdout is a machine summary, never a receipt.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tomllib
from contextlib import closing

# Ensure the repository root is ahead of any config directory on sys.path.
_root = Path(__file__).resolve().parents[1]
if not (_root / 'dokimasia' / '__init__.py').is_file():
    _root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_root))

CONFIGS: dict[str, Path] = {}


def reputation_paths(configs=CONFIGS):
    """Read allowlisted TOMLs only; never resolve/read IMAP password files."""
    result = {}
    for mailbox, path in configs.items():
        data = tomllib.loads(Path(path).read_text(encoding='utf-8'))
        if data.get('imap', {}).get('mailbox') != mailbox:
            raise ValueError('allowlisted config mailbox mismatch')
        raw = data.get('escalation', {}).get('reputation_path', '')
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError('configured reputation_path missing')
        target = Path(raw).expanduser()
        if not target.is_absolute():
            raise ValueError('reputation_path must be absolute')
        result[mailbox] = str(target)
    return result


def main():
    from cron import delivery_queue
    from dokimasia import decision_gate, lane_source, tier3_delivery, typed_feedback

    paths = reputation_paths()
    with closing(lane_source.open_feedback_ledger(readonly=True)) as gate, decision_gate.lease(gate) as rollout:
        if rollout.phase in ('sealed', 'paused'):
            return
        with closing(lane_source.open_feedback_ledger(readonly=False)) as conn:
            result = tier3_delivery.flush(conn, reputation_paths=paths,
                                          queue=delivery_queue, publish=typed_feedback.publish,
                                          portal_only=rollout.active)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
