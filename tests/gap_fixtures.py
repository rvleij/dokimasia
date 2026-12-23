"""Synthetic fixture transports; no secrets, sockets, real models or production data."""
import contextlib, io, dataclasses
from typing import Any
from unittest.mock import patch
from dokimasia import main, classify, escalation
from dokimasia.config import Config,ImapCfg,FoldersCfg,DeliveryCfg,LlmCfg,LimitsCfg,ActionsCfg,BillsCfg,BrandsCfg,EscalationCfg
OLD_IBAN='NL91ABNA0417164300'; NEW_IBAN='NL20INGB0001234567'
SENDER='supplier@example.org'
def config(mailbox='robin@example.com',mode='move'):
    return Config(ImapCfg('invalid.test',993,mailbox,'TEST ONLY',idle=False),FoldersCfg(),DeliveryCfg(),LlmCfg(base_url='https://invalid.test',key_env='TEST_NO_KEY'),LimitsCfg(),ActionsCfg(mode),BillsCfg(),BrandsCfg(),escalation=EscalationCfg(enabled=True,first_name='Robin'))
def invoice(iban=OLD_IBAN,mid='<invoice@test>',sender=SENDER,extra='',auth='dmarc=pass; spf=pass; dkim=pass'):
    return (f'From: Supplier <{sender}>\nTo: Accounts <robin@example.com>\nSubject: Factuur november\nMessage-ID: {mid}\nAuthentication-Results: mail.example.com; {auth}\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="TEST"\n\n--TEST\nContent-Type: text/plain; charset=utf-8\n\nUw reguliere factuur voor november: EUR 100.00. Rekening: {iban}.\n{extra}\n--TEST\nContent-Type: application/pdf\nContent-Disposition: attachment; filename="factuur.pdf"\n\nTEST FIXTURE NOT A PDF\n--TEST--\n').encode()
class Box:
    def __init__(self,raw,history=40,sent=0):self.raw=raw;self.history=history;self.sent=sent;self.calls=[]
    def fetch_raw(self,uid):self.calls.append(('FETCH',uid));return self.raw
    def count_sent_to(self,addr):self.calls.append(('SENT',addr));return self.sent
    def count_from(self,addr,folders,exclude_uid=None):self.calls.append(('HISTORY',addr));return self.history
    def current_flags(self,uid):return []
    def remove_flag(self,uid,flag):self.calls.append(('REMOVE_FLAG',uid,flag));return True
    def add_flag(self,uid,flag):self.calls.append(('FLAG',uid,flag));return True
    def ensure_folder(self,name):self.calls.append(('ENSURE',name))
    def copy_to(self,uid,folder,mid):self.calls.append(('COPY',folder,mid));return True
    def safe_expunge(self,uid):self.calls.append(('GUARDED_EXPUNGE',uid));return True
class FrozenBaseline:
    def __init__(self,rel):self.rel=rel;self.calls=[]
    def lookup(self,*args,**kw):self.calls.append((args,kw));return dict(self.rel)
    def lookup_current(self, mailbox, addr):
        from datetime import datetime, timezone
        from dokimasia.baseline import counting_context
        now = datetime.now(timezone.utc)
        self.calls.append(((mailbox, addr), {}))
        return dict(mailbox=mailbox, addr=addr, first_seen=self.rel.get('first_seen'),
                    kind=self.rel.get('kind') if self.rel.get('kind_source') == 'human' else None,
                    kind_source='human' if self.rel.get('kind_source') == 'human' else None,
                    counts=counting_context(dict(self.rel, observed_at=now, as_of=now)))
def run(s,cfg,raw,uid=1,baseline=None,verdict=None,history=40,sent=0,second_opinion=None,card_guard=False) -> dict[str, Any]:
    s.mailbox=cfg.imap.mailbox;s.set_uidvalidity(cfg.imap.mailbox,1)
    box=Box(raw,history,sent);seen={};real=escalation.contact_decision
    def capture(verdict, sig, contact):
        sig, decision=real(verdict, sig, contact)
        seen.update(signals=sig, contact=contact)
        return sig, decision
    model=verdict or classify.Verdict(verdict='safe',confidence=1,category='bill',bill={},reasons=['TEST MODEL INPUT'])
    with patch.object(classify,'call',return_value=model) as calls,patch.object(classify,'second_opinion',return_value=second_opinion),patch.object(classify,'api_key_from_env',return_value='TEST'),patch.object(escalation,'contact_decision',side_effect=capture),contextlib.redirect_stdout(io.StringIO()) as out:
        action=main.process_uid(cfg,s,box,uid,dry_run=False,baseline=baseline,card_guard=card_guard)
    return dict(seen,action=action,imap=box.calls,modelcalls=calls.call_count,journal=out.getvalue())
