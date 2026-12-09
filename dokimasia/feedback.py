"""Incident-bound tier-3 result contract. Conclusions never authorize payments."""
VERDICTS=frozenset({'genuine','scam','uncertain','inconclusive','review','suspicious','phishing'})
ACTIONS=frozenset({'','none','review','do_not_reply','verify_independently','monitor'})

def valid_feedback(obj, mailbox):
    if not isinstance(obj,dict) or not mailbox or obj.get('mailbox')!=mailbox:return False
    verdict, action = obj.get('verdict'), obj.get('action', '')
    if not isinstance(verdict,str) or not isinstance(action,str):return False
    if verdict not in VERDICTS or action not in ACTIONS:return False
    for k in ('sender','dossier'):
        if not isinstance(obj.get(k),str) or not obj[k].strip():return False
    if any(obj.get(k) for k in ('approved','approve_payment','payment_approved','trusted_by_model')):return False
    eid=obj.get('escalation_id');mid=obj.get('message_id')
    if eid is not None and (type(eid) is not int or eid<=0):return False
    if mid is not None and not isinstance(mid,str):return False
    if not eid and not (mid or '').strip():return False
    return True

def matches_incident(obj, row):
    if obj.get('mailbox') != row.get('mailbox') or obj.get('sender','').strip().lower() != (row.get('from_addr') or '').lower():return False
    if obj.get('escalation_id') is not None and obj['escalation_id'] != row['id']:return False
    if obj.get('message_id') and obj['message_id'] != row.get('message_id'):return False
    if obj.get('campaign') and obj['campaign'] != row.get('campaign'):return False
    return True
