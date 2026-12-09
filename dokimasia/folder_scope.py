"""Operator-approved live scope: INBOX only.

This policy does not enumerate or scan IMAP folders. Historical baseline harvest
is separate from live judgement and does not imply coverage of other folders.
"""
from __future__ import annotations


def judgement_scope(folder: str) -> dict:
    if folder.upper() == 'INBOX':
        return {'judgement': 'included', 'reason': 'live INBOX judge'}
    return {'judgement': 'excluded',
            'reason': 'operator-approved INBOX-only monitoring; filtered/filed mail is outside live scope; baseline is NOT judgement'}
