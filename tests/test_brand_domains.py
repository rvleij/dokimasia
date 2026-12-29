"""Brand sets and proposals: synthetic mail, mocked VT, real decisions/stores."""
import dataclasses
import datetime as dt
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gap_fixtures import config, run, FrozenBaseline
from dokimasia import brand_candidates as C, brand_domains as D, classify, features, policy, signals, taxonomy, virustotal
from dokimasia.config import BrandsCfg, load_config
from tests._fake_store import Store

SETS = {'DHL': D.VERIFIED['DHL'], 'ABN AMRO': ('abnamro.nl',), 'PostNL': ('postnl.nl',), 'DPD': D.VERIFIED['DPD']}
CAND = 'abn-amro-berichten.net'
MAILBOX = 'test@example.org'


def mail(domain='dhlecommerce.nl', brand='DHL eCommerce', auth='pass', authdom=None):
    return features.parse_message((f'From: {brand} <noreply@{domain}>\nTo: test@example.org\n'
        f'Subject: Woensdag komen we bij je langs\nMessage-ID: <TEST-brands-{domain}@example.org>\n'
        f'Authentication-Results: mail.example.com; spf=pass; dkim=pass; dmarc={auth} header.from={authdom or domain}\n'
        'X-Spamd-Result: default: False [-0.17 / 15.00]; DMARC_POLICY_ALLOW(0)\n'
        f'Content-Type: text/html\n\n<p>Uw pakket komt woensdag.</p><a href="https://{domain}/track">Pakket volgen</a>').encode())


def gates(msg=None, **overrides):
    msg = msg or mail(CAND, 'ABN AMRO')
    args = dict(sets=SETS, authserv='mail.example.com', mailbox=MAILBOX,
                vt=[dict(host=CAND,status='ok',malicious=0,suspicious=0,total=92)],
                history_hits=75, relation=dict(in_n=75,first_seen=dt.date(2026,11,2)))
    args.update(overrides)
    return C.eligible(msg, **args)


class BrandSets(unittest.TestCase):
    def test_legacy_config_becomes_owned_sets_without_onvz_index_error(self):
        cfg=BrandsCfg(('DHL','ONVZ','ING'),('dhl.com','onvz.nl','onvzzorg.nl','ing.nl'))
        self.assertEqual(set(cfg.domains['DHL']),set(D.VERIFIED['DHL']))
        self.assertEqual(set(cfg.domains['ONVZ']),{'onvz.nl','onvzzorg.nl'})
        self.assertEqual(set(cfg.domains['ING']),set(D.VERIFIED['ING']))
        self.assertNotIn('onvz.nl',cfg.domains['DHL'])

    def test_new_toml_table_and_subdomain_normalization(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'test.toml'
            p.write_text('[imap]\nmailbox="test@example.org"\npassword="TEST"\n[brands.domains]\nDHL=["dhl.com","my.dhlecommerce.nl"]\n')
            cfg=load_config(p)
            self.assertEqual(cfg.brands.names,('DHL',))
            self.assertEqual(set(cfg.brands.domains['DHL']),{'dhl.com','dhlecommerce.nl'})

    def test_dhl_incident_floor_safe_no_alert_no_flag(self):
        msg=mail()
        sig=signals.rule_signals(msg,brands=tuple(SETS),brand_domains=SETS,history_hits=75,
                                 personal_contact=False, relation=dict(in_n=75,out_n=0,reply_rate=0))
        self.assertEqual(sig['floor'],'safe'); self.assertFalse(sig['hard'])
        self.assertFalse(any('merk' in h or 'lijken-op' in h for h in sig['hits']))
        decision=policy.decide(classify.Verdict('safe',.9,'notification',['TEST']),sig)
        self.assertFalse(decision.alert); self.assertEqual(decision.action,'none')
        with tempfile.TemporaryDirectory() as tmp, patch.dict('os.environ',{'VIRUSTOTAL_API_KEY':''}):
            s=Store(str(pathlib.Path(tmp)/'test.db'))
            cfg=dataclasses.replace(config(MAILBOX),brands=BrandsCfg(tuple(SETS),SETS))
            r=run(s,cfg,msg.as_bytes(),history=75,baseline=FrozenBaseline(dict(in_n=75,out_n=0,reply_rate=0)))
            self.assertEqual(r['signals']['floor'],'safe')
            self.assertFalse([a for a in r['imap'] if a[0] in ('FLAG','COPY','GUARDED_EXPUNGE')])
            self.assertEqual(s.pending_alerts(),[])
            s.close()

    def test_hard_dhl_packet_fail_unchanged_before_and_after_expansion(self):
        for domains in (('dhl.com',),D.VERIFIED['DHL']):
            sig=signals.rule_signals(mail('dhl-pakket.nl',auth='fail'),brands=('DHL',),
                                     brand_domains={'DHL':domains},history_hits=75)
            self.assertEqual(sig['floor'],'suspicious'); self.assertTrue(sig['hard'])
            self.assertIn('lijken-op-domein dhl-pakket.nl',sig['hard_hits'])

    def test_new_official_domain_gets_its_own_edit_distance_protection(self):
        sig=signals.rule_signals(mail('dhlecomerce.nl'),brands=('DHL',),brand_domains=SETS,history_hits=75)
        self.assertEqual(sig['floor'],'suspicious'); self.assertTrue(sig['hard'])
        self.assertTrue(any('~ dhlecommerce.nl' in h for h in sig['hits']))

    def test_another_official_brand_cannot_impersonate_dhl(self):
        sig=signals.rule_signals(mail('postnl.nl'),brands=tuple(SETS),brand_domains=SETS,history_hits=75)
        self.assertEqual(sig['floor'],'review')
        self.assertTrue(any('is niet van dat merk' in h for h in sig['hits']))

    def test_carrier_domain_not_taxonomy_substring_is_shared(self):
        for brand, domains in D.CARRIER_DOMAINS.items():
            for domain in domains:
                self.assertEqual(taxonomy.rule_intent({'from_dom':domain}),('order/delivery','carrier-domain'))
                sig=signals.rule_signals(mail(domain,brand),brands=tuple(D.VERIFIED),brand_domains=D.VERIFIED,history_hits=75)
                self.assertEqual(sig['floor'],'safe')
        self.assertNotEqual(taxonomy.rule_intent({'from_dom':'dhl-attacker.nl'}),('order/delivery','carrier-domain'))


class CandidateGates(unittest.TestCase):
    def test_all_five_propose_but_do_not_change_config_or_floor(self):
        before=repr(SETS); p=gates(); self.assertEqual(len(p),1)
        self.assertEqual(p[0]['history_hits'],75); self.assertEqual(p[0]['first_seen'],'2026-11-02')
        self.assertEqual(repr(SETS),before)
        sig=signals.rule_signals(mail(CAND,'ABN AMRO'),brands=tuple(SETS),brand_domains=SETS,history_hits=75)
        self.assertEqual(sig['floor'],'review'); self.assertFalse(sig['hard'])

    def test_each_missing_gate_independently_refuses(self):
        self.assertEqual(gates(mail(CAND,'ABN AMRO','fail')),[])
        self.assertEqual(gates(mail(CAND,'ABN AMRO',authdom='attacker.org')),[])
        self.assertEqual(gates(mail('x-abnamro-berichten.net','ABN AMRO')),[])
        self.assertEqual(gates(mail('dhl-pakket.nl','DHL')),[])
        self.assertEqual(gates(history_hits=1),[])
        self.assertEqual(gates(relation=dict(in_n=1,first_seen=dt.date(2026,11,2))),[])
        self.assertEqual(gates(relation=dict(in_n=75)),[])
        self.assertEqual(gates(relation=dict(in_n=75,first_seen=dt.date(2026,11,2),mailbox='other@example.org')),[])
        self.assertEqual(gates(relation=dict(in_n=75,first_seen=dt.date(2026,11,2),addr='other@example.org')),[])

    def test_clean_vt_alone_and_bad_or_missing_vt_never_propose(self):
        self.assertEqual(gates(mail('stranger.net','ABN AMRO')),[])
        self.assertEqual(gates(mail(CAND,'ordinary sender')),[])
        for vt in ([],[dict(host=CAND,status='timeout')],[dict(host=CAND,status='unknown')],
                   [dict(host=CAND,status='ok',malicious=1,suspicious=0,total=92)],
                   [dict(host=CAND,status='ok',malicious=0,suspicious=1,total=92)],
                   [dict(host=CAND,status='ok',malicious=0,suspicious=0,total=0)],
                   [dict(host='sub.'+CAND,status='ok',malicious=0,suspicious=0,total=92)]):
            self.assertEqual(gates(vt=vt),[])
            sig=signals.rule_signals(mail(CAND,'ABN AMRO'),brands=tuple(SETS),brand_domains=SETS,
                                     virustotal=vt,history_hits=75)
            self.assertEqual(sig['floor'],'review')

    def test_forged_authserv_and_subdomain_token_are_refused(self):
        msg=mail(CAND,'ABN AMRO'); msg.replace_header('Authentication-Results',f'mail.example.com.attacker; dmarc=pass header.from={CAND}')
        self.assertEqual(gates(msg),[])
        self.assertEqual(gates(mail('abn-amro.attacker.net','ABN AMRO')),[])

    def test_proposal_never_displaces_existing_vt_link_hard_hits(self):
        msg = mail(CAND, 'ABN AMRO')
        msg.set_payload(''.join(f'<a href="https://{h}/">link</a>' for h in
                                ('first.example.com', 'second.example.com', 'third.example.com')))
        def result(host, *_):
            return dict(host=host, status='ok', malicious=20 if host.startswith('third.') else 0,
                        suspicious=0, total=92)
        with tempfile.TemporaryDirectory() as tmp:
            s = Store(str(pathlib.Path(tmp)/'test.db')); s.mailbox = MAILBOX
            with patch.object(virustotal, 'fetch', side_effect=result) as fetch:
                out = virustotal.lookup(msg, s, api_key='TEST', extra_hosts=(CAND,), now=100)
                by_host = {v['host']: v for v in out}
                self.assertEqual({h for h, v in by_host.items() if v['status'] == 'ok'},
                                 {'first.example.com', 'second.example.com', 'third.example.com'})
                self.assertEqual(by_host[CAND]['status'], 'unknown')
                self.assertEqual(by_host[CAND]['reason'], 'live_budget')
                self.assertEqual(fetch.call_count, 3)
            self.assertEqual(gates(msg, vt=out), [])
            sig = signals.rule_signals(msg, brands=tuple(SETS), brand_domains=SETS,
                                       virustotal=out, history_hits=75)
            self.assertEqual(sig['floor'], 'suspicious'); self.assertTrue(sig['hard'])
            self.assertTrue(any('third.example.com' in h for h in sig['hard_hits']))
            s.close()

    def test_vt_extra_sender_uses_same_cache_transport_and_quota(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Store(str(pathlib.Path(tmp)/'test.db')); s.mailbox=MAILBOX
            with patch.object(virustotal,'fetch',return_value=dict(host=CAND,status='ok',malicious=0,suspicious=0,total=92)) as fetch:
                out=virustotal.lookup(mail(CAND,'ABN AMRO'),s,api_key='TEST',extra_hosts=(CAND,),now=100)
                self.assertEqual(len(out),1); self.assertEqual(fetch.call_count,1)
                again=virustotal.lookup(mail(CAND,'ABN AMRO'),s,api_key='TEST',extra_hosts=(CAND,),now=101)
                self.assertTrue(again[0]['cached']); self.assertEqual(fetch.call_count,1)
            s.close()

if __name__=='__main__': unittest.main()
