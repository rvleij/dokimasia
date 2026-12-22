import sys,pathlib,unittest,json,dataclasses
from contextlib import closing
import os
from unittest.mock import patch

from dokimasia import actions, baseline as baseline_mod, bills, decision_read, features
from tests.test_decisions_pg import ACL, PARTNER, ROBIN, SOCKET, DecisionFixture, db
sys.path.insert(0,str(pathlib.Path(__file__).parent))
from gap_fixtures import *
from test_mailbox_isolation import PgIsolation,SqliteIsolation,A,B
class PaymentCases:
    def anchor(self,sender=SENDER,mailbox=A):
        self.s.mailbox=mailbox
        if hasattr(self.s,'verify_payment_anchor'):
            self.s.verify_payment_anchor(sender,OLD_IBAN,verified_by='TEST explicit fixture',source_message_id='<TEST verified anchor>')
        else:
            sql='CREATE TABLE IF NOT EXISTS payment_anchors(mailbox TEXT,from_addr TEXT,iban TEXT,verified_by TEXT,source_message_id TEXT,verified_at DOUBLE PRECISION)'
            if hasattr(self.s,'_exec'):
                self.s._exec(sql);self.s._exec('INSERT INTO payment_anchors VALUES(%s,%s,%s,%s,%s,%s)',(mailbox,sender,OLD_IBAN,'TEST explicit fixture','<TEST anchor>',1))
            else:
                self.s.db.execute(sql);self.s.db.execute('INSERT INTO payment_anchors VALUES(?,?,?,?,?,?)',(mailbox,sender,OLD_IBAN,'TEST explicit fixture','<TEST anchor>',1))
    def inspect_run(self,raw=None,cfg=None,uid=1,baseline=None,verdict=None):
        r=run(self.s,cfg or config(),raw or invoice(NEW_IBAN),uid=uid,baseline=baseline,verdict=verdict)
        self.s.mailbox=(cfg or config()).imap.mailbox
        return r
    def test_same_shape_new_iban_safe_model_escalates(self):
        self.anchor();r=self.inspect_run()
        self.assertEqual(r['signals']['floor'],'review')
        self.assertEqual(len(self.s.pending_escalations()),0)
        self.assertEqual(len(self.s.pending_alerts()),1)
        self.assertEqual(r['modelcalls'],1)
        rows=self.s._rows('SELECT decision_evidence FROM mail WHERE mailbox=?',(A,))
        evidence=json.loads(rows[0]['decision_evidence']);self.assertEqual(evidence['payment']['unknown_accounts'],[NEW_IBAN])
        self.assertEqual(evidence['payment']['anchor_status'],'verified')
    def test_old_account_does_not_raise_payment(self):
        self.anchor();r=self.inspect_run(invoice(OLD_IBAN));self.assertEqual(r['signals']['floor'],'safe');self.assertFalse(r['signals'].get('payment',{}).get('changed'))
    def test_no_anchor_does_not_invent_trust(self):
        r=self.inspect_run();self.assertFalse(r['signals'].get('payment',{}).get('changed'))
        if hasattr(self.s,'payment_anchors'):self.assertEqual(self.s.payment_anchors(SENDER),[])
    def test_invalid_checksum_is_not_claimed(self):
        self.anchor();r=self.inspect_run(invoice('NL20INGB0001234568'));self.assertEqual(r['signals']['floor'],'safe')
    def test_repeated_new_account_never_becomes_anchor(self):
        self.anchor()
        for i in (1,2):
            r=self.inspect_run(invoice(NEW_IBAN,mid=f'<repeat-{i}@test>'),uid=i)
            self.assertEqual(r['signals']['floor'],'review')
        self.assertEqual(len(self.s.pending_escalations()),0)
        self.assertEqual(len(self.s.pending_alerts()),2)
    def test_quoted_multiple_accounts_are_uncertain_not_silenced(self):
        self.anchor();r=self.inspect_run(invoice(OLD_IBAN,extra='> Previous reply: '+NEW_IBAN))
        self.assertEqual(r['signals']['floor'],'review');self.assertTrue(r['signals']['payment']['uncertain'])
    def test_human_trust_thin_and_newsletter_do_not_silence_payment(self):
        self.anchor();rel=FrozenBaseline({'kind':'vertrouwd','kind_source':'human','in_n':1,'out_n':0,'dev_kinds':[]})
        v=classify.Verdict(verdict='safe',confidence=1,category='notification',bill={})
        cfg=dataclasses.replace(config(),trusted_senders=(SENDER,))
        r=self.inspect_run(cfg=cfg,baseline=rel,verdict=v)
        self.assertEqual(r['signals']['floor'],'review');self.assertEqual(len(self.s.pending_escalations()),0);self.assertEqual(len(self.s.pending_alerts()),1)
    def test_own_domain_window_does_not_silence_payment(self):
        sender='supplier@example.com';self.anchor(sender)
        r=self.inspect_run(invoice(NEW_IBAN,sender=sender,auth='smtp.auth=supplier@example.com'))
        self.assertEqual(r['signals']['floor'],'review');self.assertEqual(len(self.s.pending_escalations()),0);self.assertEqual(len(self.s.pending_alerts()),1)
    def test_daycap_preserves_review_and_immediate_warning(self):
        self.anchor();cfg=dataclasses.replace(config(),escalation=dataclasses.replace(config().escalation,max_per_day=0))
        r=self.inspect_run(cfg=cfg);self.assertEqual(r['signals']['floor'],'review');self.assertEqual(len(self.s.pending_escalations()),0)
        alerts=self.s.pending_alerts();self.assertEqual(len(alerts),1);self.assertIn('IBAN',alerts[0]['text'])
    def test_anchor_is_mailbox_and_sender_specific(self):
        self.anchor();r=self.inspect_run(cfg=config(B));self.assertEqual(r['signals']['floor'],'safe')
    def test_body_budget_is_a_measured_coverage_boundary(self):
        # Deterministic payment body scan is decoupled from cfg.llm.max_body_chars and bounded
        # by features.PAYMENT_BODY_SCAN_CHARS (64 KiB), propagating body_truncated when exceeded.
        from dokimasia import features
        self.anchor()
        cfg = dataclasses.replace(config(), llm=dataclasses.replace(config().llm, max_body_chars=100))
        raw_within = invoice(OLD_IBAN, extra='TEST padding ' * 100 + ' rekening: ' + NEW_IBAN)
        r_within = self.inspect_run(raw_within, cfg=cfg)
        self.assertTrue(r_within['signals']['payment']['changed'])
        self.assertEqual(r_within['signals']['payment']['unknown_accounts'], [NEW_IBAN])
        self.assertFalse(r_within['signals']['payment'].get('body_truncated'))

        raw_over = invoice(
            OLD_IBAN,
            extra='P' * (features.PAYMENT_BODY_SCAN_CHARS + 512) + ' rekening: ' + NEW_IBAN,
        )
        r_over = self.inspect_run(raw_over, cfg=cfg)
        self.assertTrue(r_over['signals']['payment'].get('body_truncated'))
        self.assertFalse(r_over['signals']['payment']['changed'])
        self.assertEqual(r_over['signals']['payment']['unknown_accounts'], [])
    def test_model_bill_checks_precede_insert(self):
        self.anchor()
        v=classify.Verdict(verdict='safe',confidence=1,category='bill',bill={'payee':'TEST Supplier','amount':'100.00','iban':NEW_IBAN})
        r=self.inspect_run(verdict=v);self.assertEqual(r['signals']['floor'],'review');self.assertEqual(len(self.s.pending_alerts()),1)
    def test_html_only_iban_swap_in_multipart_alternative_raises_review(self):
        from email.message import EmailMessage
        self.anchor()
        m = EmailMessage()
        m['From'] = SENDER
        m['To'] = A
        m['Subject'] = 'TEST Factuur 2026-99'
        m['Message-ID'] = '<html-iban-swap@test>'
        m['Authentication-Results'] = 'mail.example.com; spf=pass; dkim=pass; dmarc=pass'
        m.set_content(f'TEST factuur. Betaal EUR 100,00 naar {OLD_IBAN} binnen 14 dagen.\n')
        m.add_alternative(
            f'<html><body><p>TEST factuur. Betaal EUR 100,00 naar {NEW_IBAN} binnen 14 dagen.</p></body></html>',
            subtype='html',
        )
        r = self.inspect_run(m.as_bytes())
        self.assertEqual(r['signals']['floor'], 'review')
        self.assertTrue(r['signals']['payment']['changed'])
        self.assertEqual(r['signals']['payment']['unknown_accounts'], [NEW_IBAN])
        self.assertEqual(len(self.s.pending_alerts()), 1)
    def test_identical_iban_in_plain_and_html_stays_safe_and_certain(self):
        from email.message import EmailMessage
        self.anchor()
        m = EmailMessage()
        m['From'] = SENDER
        m['To'] = A
        m['Subject'] = 'TEST Factuur 2026-100'
        m['Message-ID'] = '<html-iban-same@test>'
        m['Authentication-Results'] = 'mail.example.com; spf=pass; dkim=pass; dmarc=pass'
        m.set_content(f'TEST factuur. Betaal EUR 100,00 naar {OLD_IBAN} binnen 14 dagen.\n')
        m.add_alternative(
            f'<html><body><p>TEST factuur. Betaal EUR 100,00 naar {OLD_IBAN} binnen 14 dagen.</p></body></html>',
            subtype='html',
        )
        r = self.inspect_run(m.as_bytes())
        self.assertEqual(r['signals']['floor'], 'safe')
        self.assertFalse(r['signals']['payment']['changed'])
        self.assertFalse(r['signals']['payment']['uncertain'])


class DuplicateIbanDeviationUnitTests(unittest.TestCase):
    """Paired synthetic unit tests for identical vs distinct IBANs across attachments and body."""

    def test_two_pdfs_same_unanchored_iban_is_certain(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "a" * 64}},
            {"iban": f" {OLD_IBAN[:4]} {OLD_IBAN[4:]} ".lower(), "quoted": False,
             "source": "received_attachment", "attachment": {"index": 2, "sha256": "b" * 64}},
        ]
        res = bills.payment_deviation(
            accounts, [], mailbox=A, from_addr=SENDER, message_id="<dup-pdf-unanchored@test>"
        )
        self.assertFalse(res["uncertain"])
        self.assertFalse(res["changed"])
        self.assertEqual(res["anchor_status"], "missing")
        self.assertEqual(res["source"], "received_attachment")
        # Both per-attachment provenance entries stay intact for durable_payment / observe_payment
        self.assertEqual(len(res["accounts"]), 2)

    def test_body_and_pdf_same_unanchored_iban_is_certain_received_mixed(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": False, "source": "received_body"},
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "c" * 64}},
        ]
        res = bills.payment_deviation(
            accounts, [], mailbox=A, from_addr=SENDER, message_id="<mixed-same@test>"
        )
        self.assertFalse(res["uncertain"])
        self.assertFalse(res["changed"])
        self.assertEqual(res["anchor_status"], "missing")
        self.assertEqual(res["source"], "received_mixed")

    def test_two_pdfs_same_anchored_iban_stays_safe_and_certain(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "a" * 64}},
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 2, "sha256": "b" * 64}},
        ]
        res = bills.payment_deviation(
            accounts, [{"iban": OLD_IBAN}], mailbox=A, from_addr=SENDER, message_id="<dup-pdf-anchored@test>"
        )
        self.assertFalse(res["uncertain"])
        self.assertFalse(res["changed"])
        self.assertEqual(res["unknown_accounts"], [])
        self.assertEqual(res["anchor_status"], "verified")

    def test_two_pdfs_different_ibans_stay_uncertain_and_changed_when_anchored(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "a" * 64}},
            {"iban": NEW_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 2, "sha256": "b" * 64}},
        ]
        unanchored = bills.payment_deviation(
            accounts, [], mailbox=A, from_addr=SENDER, message_id="<diff-pdf-unanchored@test>"
        )
        self.assertTrue(unanchored["uncertain"])
        self.assertFalse(unanchored["changed"])

        anchored = bills.payment_deviation(
            accounts, [{"iban": OLD_IBAN}], mailbox=A, from_addr=SENDER, message_id="<diff-pdf-anchored@test>"
        )
        self.assertTrue(anchored["uncertain"])
        self.assertTrue(anchored["changed"])
        self.assertEqual(anchored["unknown_accounts"], [NEW_IBAN])

    def test_body_and_tampered_pdf_different_ibans_flag_uncertain_and_changed(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": False, "source": "received_body"},
            {"iban": NEW_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "d" * 64}},
        ]
        res = bills.payment_deviation(
            accounts, [{"iban": OLD_IBAN}], mailbox=A, from_addr=SENDER, message_id="<tampered-pdf@test>"
        )
        self.assertTrue(res["uncertain"])
        self.assertTrue(res["changed"])
        self.assertEqual(res["unknown_accounts"], [NEW_IBAN])
        self.assertEqual(res["source"], "received_mixed")

    def test_two_pdfs_same_changed_iban_still_flags_changed_review(self):
        accounts = [
            {"iban": NEW_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "e" * 64}},
            {"iban": NEW_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 2, "sha256": "f" * 64}},
        ]
        res = bills.payment_deviation(
            accounts, [{"iban": OLD_IBAN}], mailbox=A, from_addr=SENDER, message_id="<dup-changed-pdf@test>"
        )
        self.assertTrue(res["changed"])
        self.assertFalse(res["uncertain"])
        self.assertEqual(res["unknown_accounts"], [NEW_IBAN])

    def test_quoted_body_iban_plus_same_pdf_iban_stays_conservatively_uncertain(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": True, "source": "received_body"},
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment",
             "attachment": {"index": 1, "sha256": "1" * 64}},
        ]
        res = bills.payment_deviation(
            accounts, [], mailbox=A, from_addr=SENDER, message_id="<quoted-plus-pdf@test>"
        )
        self.assertTrue(res["uncertain"])

    def test_missing_iban_entry_stays_fail_closed_uncertain(self):
        accounts = [
            {"iban": OLD_IBAN, "quoted": False, "source": "received_attachment"},
            {"iban": "", "quoted": False, "source": "received_attachment"},
        ]
        res = bills.payment_deviation(
            accounts, [], mailbox=A, from_addr=SENDER, message_id="<blank-iban@test>"
        )
        self.assertTrue(res["uncertain"])

    def test_investigator_worker_build_job_payload_dedupes_identical_ibans_without_clipping_distinct(self):
        from dokimasia import investigation_evidence as ie, investigator_worker as iw, policy

        # Many attachments with identical IBAN followed by a distinct second IBAN:
        # deduplication must keep the distinct second IBAN visible within PAYMENT_LIMIT.
        many_same = [{"iban": OLD_IBAN, "source": "received_attachment"} for _ in range(12)]
        many_same.append({"iban": NEW_IBAN, "source": "received_attachment"})
        pay = bills.payment_deviation(
            many_same, [], mailbox=A, from_addr=SENDER, message_id="<many-att@test>"
        )
        self.assertTrue(pay["uncertain"])
        payload = iw.build_job_payload(
            facts={"from_addr": SENDER, "from_domain": "example.test", "registrable_domain": "example.test"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"floor": "review", "hard": False},
            verdict=classify.Verdict(verdict="safe", confidence=0.92, category="bill"),
            decision=policy.Decision(action="flag_only", level=1),
            payment=pay,
        )
        sp = payload["payment"]
        self.assertEqual([a["iban"] for a in sp["accounts"]], [OLD_IBAN, NEW_IBAN])
        self.assertTrue(sp["uncertain"])
        self.assertEqual(sp["source"], "received_attachment")
        self.assertFalse(ie.payment_incomplete(sp))

        # Blank/malformed account entry MUST be preserved so payment_incomplete() stays fail-closed.
        malformed_pay = {
            "changed": False,
            "uncertain": True,
            "anchor_status": "missing",
            "source": "received_attachment",
            "accounts": [{"iban": OLD_IBAN}, {"iban": ""}],
            "unknown_accounts": [],
            "anchors": [],
        }
        payload_bad = iw.build_job_payload(
            facts={"from_addr": SENDER, "from_domain": "example.test", "registrable_domain": "example.test"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"floor": "review", "hard": False},
            verdict=classify.Verdict(verdict="safe", confidence=0.92, category="bill"),
            decision=policy.Decision(action="flag_only", level=1),
            payment=malformed_pay,
        )
        self.assertTrue(ie.payment_incomplete(payload_bad["payment"]))


class SqlitePayment(PaymentCases,unittest.TestCase):
    setUp=SqliteIsolation.setUp
    tearDown=SqliteIsolation.tearDown
class FloorPortalFixture(DecisionFixture):
    _original_pg_setup = PgIsolation.setUp

    @classmethod
    def setUpClass(cls):
        if not SOCKET:
            if os.environ.get('DOKIMASIA_DSN'):
                raise RuntimeError('floor portal tests require the disposable decision socket and real roles')
            return  # Keep the existing per-test optional-PG skip in setUp.
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        if not SOCKET:
            return self._original_pg_setup()
        super().setUp()
        self.query('TRUNCATE mail, escalations, payment_anchors, ledger_correspondents, '
                   'ledger_own_domain_floor, campaign_observations, shared_campaigns, flag_deepening RESTART IDENTITY CASCADE')
        extra = [
            tbl for tbl in (
                'thread_state', 'contact_identity_graph', 'sender_style_profile',
                'domain_style_profile', 'mailbox_profile', 'mailbox_flood_state',
                'sender_infra',
            )
            if self.query("SELECT to_regclass(%s) IS NOT NULL", (tbl,))[0][0]
        ]
        if extra:
            self.query('TRUNCATE ' + ', '.join(extra) + ' RESTART IDENTITY CASCADE')
        from dokimasia.store import Store
        self.s = Store(self.admin.dsn)
        self.addCleanup(self.s.close)
        self.s.mailbox = A
        dns = patch('dokimasia.flag_investigation.dns_address', return_value=False)
        dns.start()
        self.addCleanup(dns.stop)

    @classmethod
    def tearDownClass(cls):
        if SOCKET:
            super().tearDownClass()

    def floor_case(self, run_result, uid, mid, *, mailbox=A, floor='review'):
        self.assertEqual(run_result['action'], 'flag_only')
        rows = self.s._rows('''SELECT m.message_id,m.verdict,m.decision_evidence,d.id,d.source_id,
                                      d.source_version,d.source_folder,a.kind,a.text,a.mailbox AS alert_mailbox
                               FROM mail m JOIN decision d ON d.mailbox=m.mailbox AND d.kind='mail'
                                 AND d.source_id=m.uidvalidity::text || ':' || m.uid::text
                               JOIN alerts a ON d.alert_id=a.id
                               WHERE m.mailbox=? AND m.uidvalidity=1 AND m.uid=?''', (mailbox, uid))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row['message_id'], row['source_id'], row['source_version'], row['source_folder']),
                         (mid, f'1:{uid}', 1, 'INBOX'))
        levels = {'review': (1, 'yellow', 'review'), 'suspicious': (2, 'orange', 'high'),
                  'phishing': (3, 'red', 'high')}
        level, colour, kind = levels[floor]
        self.assertEqual((row['verdict'], row['kind'], row['alert_mailbox']), ('safe', kind, mailbox))
        self.assertNotIn(NEW_IBAN, row['text'])
        evidence = json.loads(row['decision_evidence'])
        self.assertEqual((evidence['floor'], evidence['effective_level']), (floor, level))
        dossier = evidence['investigation']
        self.assertTrue(dossier['completed'])
        self.assertEqual(dossier['first']['level'], evidence['effective_level'])
        self.assertEqual(dossier['first']['colour'], colour)
        self.assertEqual(dossier['floor'], floor)
        self.assertTrue(evidence['result']['in_place'])
        self.assertTrue(evidence['result']['flagged'])
        self.assertFalse(evidence['result']['moved'])
        mg_kw = actions.dokimasia_keyword_for(level)
        expected_flags = (*actions.FLAG_COLOURS[colour], *((mg_kw,) if mg_kw else ()), r'\Flagged')
        self.assertEqual([c for c in run_result['imap'] if c[0] == 'FLAG'],
                         [('FLAG', uid, f) for f in expected_flags])
        self.assertFalse(any(c[0] in ('COPY', 'GUARDED_EXPUNGE') for c in run_result['imap']))
        with closing(db('dokimasia_cards')) as conn:
            owner, other = (PARTNER, ROBIN) if mailbox.startswith('partner@') else (ROBIN, PARTNER)
            self.assertIsNone(decision_read.detail(conn, ACL, other, row['id']))
            detail = decision_read.detail(conn, ACL, owner, row['id'])
        self.assertEqual((detail['mailbox'], detail['source_id'], detail['status']), (mailbox, f'1:{uid}', 'open'))
        self.assertEqual(detail['flag_investigation']['summary'], dossier['summary'])
        self.assertIn('review_valid', detail['choices'])
        return row['id'], evidence, detail


class PgPayment(PaymentCases, FloorPortalFixture, unittest.TestCase):
    def payment_case(self, run_result, uid, mid, *, mailbox=A):
        self.assertEqual(run_result['signals']['floor'], 'review')
        ident, evidence, _ = self.floor_case(run_result, uid, mid, mailbox=mailbox)
        payment = evidence['payment']
        self.assertTrue(payment['changed'])
        self.assertEqual(payment['unknown_accounts'], [NEW_IBAN])
        self.assertEqual(payment['anchor_status'], 'verified')
        dossier = evidence['investigation']
        return ident, dossier['id'], evidence['campaign_metadata']['shared_dossier_ref']

    def test_same_shape_new_iban_safe_model_escalates(self):
        self.anchor()
        anchors = self.s.payment_anchors(SENDER)
        r = self.inspect_run()
        self.payment_case(r, 1, '<invoice@test>')
        self.assertEqual(len(self.s.pending_alerts()), 1)
        self.assertEqual(r['modelcalls'], 1)
        self.assertEqual(self.s.payment_anchors(SENDER), anchors)

    def test_repeated_new_account_never_becomes_anchor(self):
        self.anchor()
        anchors = self.s.payment_anchors(SENDER)
        bindings = []
        for uid in (1, 2):
            mid = f'<repeat-{uid}@test>'
            bindings.append(self.payment_case(self.inspect_run(invoice(NEW_IBAN, mid=mid), uid=uid), uid, mid))
        self.assertEqual(len({b[0] for b in bindings}), 2)
        self.assertEqual(len({b[1] for b in bindings}), 2)
        self.assertEqual(len(self.s.pending_alerts()), 2)
        self.assertEqual(self.s.payment_anchors(SENDER), anchors)

    def test_human_trust_thin_and_newsletter_do_not_silence_payment(self):
        self.anchor()
        rel = FrozenBaseline(dict(kind='vertrouwd', kind_source='human', in_n=1, out_n=0, dev_kinds=[]))
        cfg = dataclasses.replace(config(), trusted_senders=(SENDER,))
        v = classify.Verdict(verdict='safe', confidence=1, category='notification', bill={})
        self.payment_case(self.inspect_run(cfg=cfg, baseline=rel, verdict=v), 1, '<invoice@test>')
        self.assertEqual(len(self.s.pending_alerts()), 1)
        anchors = self.s.payment_anchors(SENDER)
        contacts = self.query('SELECT to_jsonb(c) FROM contact c ORDER BY 1')
        variants = (
            (cfg, None, 'notification', False),
            (config(), rel, 'notification', False),
            (config(), None, 'newsletter', True),
        )
        for uid,(cfg_variant,baseline,category,list_mail) in enumerate(variants,2):
            with self.subTest(uid=uid, category=category):
                mid = f'<TEST-payment-floor-{uid}@test>'
                raw = invoice(NEW_IBAN,mid=mid)
                if list_mail:
                    raw = raw.replace(b'MIME-Version:',b'List-Id: TEST <fixture.example.org>\nMIME-Version:')
                model = classify.Verdict(verdict='safe',confidence=1,category=category,bill={})
                self.payment_case(self.inspect_run(raw,cfg=cfg_variant,baseline=baseline,verdict=model,uid=uid),uid,mid)
                self.assertEqual(self.s.payment_anchors(SENDER),anchors)
                self.assertEqual(self.query('SELECT to_jsonb(c) FROM contact c ORDER BY 1'),contacts)
        raw = invoice(OLD_IBAN,mid='<TEST-list-known@test>').replace(
            b'MIME-Version:',b'List-Id: TEST <fixture.example.org>\nMIME-Version:')
        before = self.query('SELECT id,text FROM alerts ORDER BY id')
        known = self.inspect_run(raw,uid=5,verdict=classify.Verdict(verdict='safe',confidence=1,category='newsletter',bill={}))
        self.assertFalse(known['signals']['payment']['changed'])
        self.assertFalse(any(hit.startswith('IBAN-afwijking:') for hit in known['signals']['hits']))
        self.assertFalse(any('IBAN-afwijking:' in text for _,text in self.query('SELECT id,text FROM alerts ORDER BY id')[len(before):]))

    def test_own_domain_window_does_not_silence_payment(self):
        sender = 'supplier@example.com'
        # The 24h thread-floor window is a legacy deviation feature outside the pilot.
        self.enterContext(patch('dokimasia.baseline.RELATION_PILOT', 'other-pilot@example.test'))
        self.anchor(sender)
        raw = invoice(NEW_IBAN, sender=sender, auth='smtp.auth=supplier@example.com').replace(
            b'MIME-Version:', b'In-Reply-To: <TEST-parent@test>\nMIME-Version:')
        keys = baseline_mod.own_domain_thread_keys(features.parse_message(raw), sender)
        self.assertIn('mid:<TEST-parent@test>', keys)
        now = 1795526400.0
        relation = FrozenBaseline(dict(kind='leverancier',in_n=40,out_n=2,days_since=1,dev_kinds=['nieuwe_vorm']))
        form_only = raw.replace(NEW_IBAN.encode(), OLD_IBAN.encode())
        with patch('dokimasia.scoped_ledger.time.time', return_value=now):
            self.s.note_own_domain_floor(['mid:<TEST-parent@test>'], raised_at=now - 60)
            self.assertTrue(self.s.own_domain_floor_recent(keys))
            self.payment_case(self.inspect_run(raw), 1, '<invoice@test>')
            mid = '<TEST-window-active@test>'
            current = self.inspect_run(form_only.replace(b'<invoice@test>',mid.encode()),uid=2,baseline=relation)
            self.assertFalse(current['signals']['payment']['changed'])
            self.assertEqual(current['signals']['floor'],'safe')
            self.assertFalse(any(h.startswith('eigen domein, wijkt af:') for h in current['signals']['hits']))
        with patch('dokimasia.scoped_ledger.time.time', return_value=now+86401):
            self.assertFalse(self.s.own_domain_floor_recent(keys))
            mid = '<TEST-window-expired@test>'
            expired = self.inspect_run(form_only.replace(b'<invoice@test>',mid.encode()),uid=3,baseline=relation)
            self.assertFalse(expired['signals']['payment']['changed'])
            self.assertTrue(any(h.startswith('eigen domein, wijkt af:') for h in expired['signals']['hits']))
            self.floor_case(expired,3,mid)

    def test_floor_second_case_requires_exact_binding(self):
        sibling = 'partner@example.com'
        self.anchor()
        self.anchor(mailbox=sibling)
        bound = []
        for box, uid in ((A, 1), (A, 2), (sibling, 3)):
            mid = f'<campaign-invoice-{uid}@test>'
            raw = invoice(NEW_IBAN, mid=mid)
            cfg = config(box)
            bound.append(self.payment_case(self.inspect_run(raw, cfg=cfg, uid=uid), uid, mid, mailbox=box))
        self.assertEqual(len({b[0] for b in bound}), 3)
        self.assertEqual(len({b[1] for b in bound}), 3)
        self.assertEqual(len({b[2] for b in bound}), 1)
        before = self.query('SELECT id,mailbox,source_id,source_digest,source_version,alert_id FROM decision ORDER BY id')
        warnings = self.query('SELECT id,mailbox,kind,text FROM alerts ORDER BY id')
        sources = self.query('SELECT mailbox,uidvalidity,uid,status,decision_evidence FROM mail ORDER BY mailbox,uid')
        self.s.mailbox = A
        self.assertFalse(self.s.is_new(A, 1, None))  # Existing exact key, without any Message-ID hint.
        box = Box(invoice(NEW_IBAN, mid='<campaign-invoice-1@test>'))
        with patch.object(classify, 'call', side_effect=AssertionError('exact replay must not classify')) as model:
            main._judge_backlog(config(A), self.s, box, [1], None, dry_run=False)
        model.assert_not_called()
        self.assertEqual(box.calls, [])
        self.assertEqual(self.query('SELECT mailbox,uidvalidity,uid,status,decision_evidence FROM mail ORDER BY mailbox,uid'), sources)
        self.assertEqual(self.query('SELECT id,mailbox,source_id,source_digest,source_version,alert_id FROM decision ORDER BY id'), before)
        self.assertEqual(self.query('SELECT id,mailbox,kind,text FROM alerts ORDER BY id'), warnings)

    def test_new_payment_evidence_is_not_same_delivery_on_reused_message_id(self):
        self.anchor()
        mid = '<reused-tracer@test>'
        first = self.inspect_run(invoice(OLD_IBAN, mid=mid), uid=1)
        self.assertEqual(first['modelcalls'], 1)
        self.assertFalse(first['signals']['payment']['changed'])
        # Deliberately retain sender, MIME shape and MID, but change the actual
        # payment evidence on a distinct arrival in the same INBOX generation.
        second = self.inspect_run(invoice(NEW_IBAN, mid=mid), uid=2)
        self.assertEqual(second['modelcalls'], 1, second['journal'])
        self.payment_case(second, 2, mid)
        self.assertEqual(len(self.s.pending_alerts()), 1)
del SqliteIsolation,PgIsolation
if __name__=='__main__':unittest.main(verbosity=2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
