"""Real sandbox + synthetic MIME through the real payment/decision/escalation chain."""
import io
import json
from email.message import EmailMessage
from pathlib import Path
import sys
import subprocess
import unittest
from unittest.mock import patch
import zipfile
import pymupdf

sys.path.insert(0, str(Path(__file__).parent))
from gap_fixtures import config, run, SENDER, OLD_IBAN, NEW_IBAN
from test_mailbox_isolation import SqliteIsolation, A, B
from attachment_harness import require_extractor_socket
from dokimasia import attachment_text as at, attachment_channel as channel, classify, bills


def pdf(text):
    with pymupdf.open() as doc:
        page = doc.new_page(); page.insert_text((70, 70), text)
        return doc.tobytes()


def office(kind, text, extra=None):
    out = io.BytesIO()
    names = {'docx': 'word/document.xml', 'xlsx': 'xl/sharedStrings.xml',
             'pptx': 'ppt/slides/slide1.xml'}
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr(names[kind], '<root><t>' + text + '</t></root>')
        for name, value in (extra or {}).items():
            z.writestr(name, value)
    return out.getvalue()


def mail(data, kind='pdf', mid='<TEST-attachment@test>'):
    msg = EmailMessage()
    msg['From'] = SENDER; msg['To'] = A; msg['Subject'] = 'Factuur november'
    msg['Message-ID'] = mid
    msg['Authentication-Results'] = 'mail.example.com; dmarc=pass; spf=pass; dkim=pass'
    msg.set_content('Uw reguliere factuur voor november. Zie bijlage.')
    mime = next((m for m, k in at.TYPES.items() if k == kind), 'application/octet-stream')
    main, sub = mime.split('/')
    msg.add_attachment(data, maintype=main, subtype=sub, filename='TEST.' + kind)
    return msg


class AttachmentPayment(unittest.TestCase):
    _sqlite_setup = SqliteIsolation.setUp

    def setUp(self):
        self._sqlite_setup()
        enabled = patch.dict('os.environ', DOKIMASIA_ATTACHMENT_EXTRACTION='1')
        enabled.start()
        self.addCleanup(enabled.stop)
    tearDown = SqliteIsolation.tearDown

    def test_explicit_disable_never_decodes_or_contacts_extractor(self):
        leaf = mail(pdf(NEW_IBAN)).get_payload()[-1]
        with patch.dict('os.environ', DOKIMASIA_ATTACHMENT_EXTRACTION='0'), \
             patch.object(channel, 'extract_external', side_effect=AssertionError('extractor contacted')), \
             patch.object(at, 'extract_sandboxed', side_effect=AssertionError('local fallback')), \
             patch.object(type(leaf), 'get_payload', side_effect=AssertionError('MIME decoded')):
            accounts, coverage = at.payment_accounts(leaf)
        self.assertEqual(accounts, [])
        self.assertEqual(coverage, [{'index': 0, 'status': 'disabled'}])

    def test_missing_or_invalid_optin_is_disabled(self):
        msg = mail(pdf(NEW_IBAN))
        for value in ('', 'true', 'yes', '01', '0'):
            with self.subTest(value=value), patch.dict('os.environ', DOKIMASIA_ATTACHMENT_EXTRACTION=value), \
                 patch.object(channel, 'extract_external', side_effect=AssertionError('extractor contacted')):
                self.assertEqual(at.payment_accounts(msg)[1][0]['status'], 'disabled')
        with patch.dict('os.environ', {}, clear=True):
            self.assertEqual(at.payment_accounts(msg)[1][0]['status'], 'disabled')

    def test_disabled_keeps_body_payment_detection(self):
        self.anchor()
        msg = mail(pdf('Gewoon document'))
        msg.get_payload(0).set_content('Nieuwe rekening ' + NEW_IBAN)
        with patch.dict('os.environ', DOKIMASIA_ATTACHMENT_EXTRACTION='0'):
            result = run(self.s, config(), msg.as_bytes())
        self.assertEqual(result['signals']['floor'], 'review')
        self.assertTrue(result['signals']['payment']['changed'])
        self.assertEqual(result['signals']['payment']['attachment_coverage'][0]['status'], 'disabled')

    def anchor(self):
        self.s.verify_payment_anchor(SENDER, OLD_IBAN, verified_by='TEST explicit verification',
                                     source_message_id='<TEST verified>')

    def inspect(self, text, cfg=None):
        return run(self.s, cfg or config(), mail(pdf(text)).as_bytes())

    def test_pdf_only_new_iban_flags_and_alerts_immediately(self):
        require_extractor_socket(self)
        self.anchor(); result = self.inspect('Factuur rekening ' + NEW_IBAN)
        self.assertEqual(result['signals']['floor'], 'review')
        self.assertEqual(result['action'], 'flag_only')
        # As for body payment deviations, the immediate alert is the warning.
        self.assertEqual(self.s.pending_escalations(), [])
        alerts = self.s.pending_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('IBAN', alerts[0]['text'])
        self.assertEqual(result['signals']['payment']['source'], 'received_attachment')
        self.assertEqual(result['signals']['payment']['unknown_accounts'], [NEW_IBAN])
        self.assertTrue(any(c[0] == 'FLAG' for c in result['imap']))
        self.assertFalse(any(c[0] == 'GUARDED_EXPUNGE' for c in result['imap']))

    def test_pdf_amount_due_date_are_transient(self):
        require_extractor_socket(self)
        self.anchor()
        result = self.inspect('IBAN ' + NEW_IBAN + '\nTotaal EUR 123,45\nVervaldatum 31-12-2026')
        account = result['signals']['payment']['accounts'][0]
        self.assertEqual(account['amount_cents'], 12345)
        self.assertEqual(account['due_date'], '2026-12-31')
        rows = self.s._rows('SELECT decision_evidence FROM mail WHERE mailbox=?', (A,))
        evidence = json.loads(rows[0]['decision_evidence'])['payment']
        self.assertNotIn('amount_cents', evidence['accounts'][0])
        self.assertNotIn('due_date', evidence['accounts'][0])

    def test_invalid_pdf_reports_gap_and_active_pdf_keeps_hard_warning(self):
        require_extractor_socket(self)
        self.anchor()
        with pymupdf.open(stream=pdf(NEW_IBAN), filetype='pdf') as d:
            d.xref_set_key(d.pdf_catalog(), 'OpenAction', '<< /S /JavaScript /JS (app.alert) >>')
            active = d.tobytes()
        cases = ((b'broken pdf', 'safe', 'none'), (active, 'suspicious', 'flag_and_move'))
        for uid, (data, floor, action) in enumerate(cases, 1):
            with self.subTest(uid=uid):
                with self.assertLogs('dokimasia', level='WARNING') as logs:
                    result = run(self.s, config(), mail(data, mid=f'<TEST-invalid-{uid}@test>').as_bytes(), uid=uid)
                signals = result['signals']
                self.assertFalse(signals['payment']['changed'])
                self.assertEqual(signals['floor'], floor)
                self.assertEqual(result['action'], action)
                self.assertEqual(signals['hard'], floor == 'suspicious')
                self.assertEqual('weaponized_attachment_active_content' in signals['signal_codes'],
                                 floor == 'suspicious')
                self.assertIn('coverage incomplete', ' '.join(logs.output))
                self.assertNotIn(NEW_IBAN, ' '.join(logs.output))
        self.assertEqual(len(self.s.pending_alerts()), 1)
        self.assertEqual(self.s.pending_escalations(), [])

    def test_plain_pdf_does_not_raise(self):
        require_extractor_socket(self)
        self.anchor(); result = self.inspect('Gewoon document zonder betaalgegevens')
        self.assertEqual(result['signals']['floor'], 'safe')
        self.assertFalse(result['signals']['payment']['changed'])
        self.assertEqual(self.s.pending_escalations(), [])
        self.assertEqual(self.s.pending_alerts(), [])

    def test_old_iban_does_not_raise(self):
        require_extractor_socket(self)
        self.anchor(); result = self.inspect(OLD_IBAN)
        self.assertEqual(result['signals']['floor'], 'safe')

    def test_no_anchor_does_not_create_one(self):
        require_extractor_socket(self)
        result = self.inspect(NEW_IBAN)
        self.assertFalse(result['signals']['payment']['changed'])
        self.assertEqual(self.s.payment_anchors(SENDER), [])

    def test_mailbox_does_not_borrow_anchor(self):
        require_extractor_socket(self)
        self.anchor(); result = self.inspect(NEW_IBAN, config(B))
        self.assertFalse(result['signals']['payment']['changed'])

    def test_sender_does_not_borrow_anchor(self):
        require_extractor_socket(self)
        self.anchor(); msg = mail(pdf(NEW_IBAN)); msg.replace_header('From', 'other@example.org')
        result = run(self.s, config(), msg.as_bytes())
        self.assertFalse(result['signals']['payment']['changed'])

    def test_invalid_checksum_does_not_raise(self):
        require_extractor_socket(self)
        self.anchor(); result = self.inspect('NL20INGB0001234568')
        self.assertFalse(result['signals']['payment']['changed'])

    def test_zero_raw_retention_provenance_present(self):
        require_extractor_socket(self)
        self.anchor(); self.inspect('PRIVATE ATTACHMENT TEXT ' + NEW_IBAN)
        rows = self.s._rows('SELECT decision_evidence FROM mail WHERE mailbox=?', (A,))
        evidence = json.loads(rows[0]['decision_evidence'])['payment']
        self.assertNotIn(NEW_IBAN, json.dumps(evidence))
        self.assertNotIn('PRIVATE ATTACHMENT TEXT', json.dumps(evidence))
        self.assertEqual(evidence['attachment_unknown_count'], 1)
        self.assertEqual(len(evidence['accounts'][0]['attachment']['sha256']), 64)
        self.assertEqual(evidence['accounts'][0]['source'], 'received_attachment')
        self.assertEqual(self.s._rows('SELECT * FROM payment_observations'), [])
        self.assertEqual(len(self.s.payment_anchors(SENDER)), 1)

    def test_unavailable_sandbox_is_visible_not_clean(self):
        self.anchor()
        with patch.dict('os.environ', DOKIMASIA_EXTRACTOR_SOCKET='/tmp/TEST-missing.sock'):
            result = self.inspect(NEW_IBAN)
        p = result['signals']['payment']
        self.assertEqual(p['attachment_coverage'][0]['status'], 'extractor_unavailable')
        self.assertFalse(p['changed'])

    def test_each_office_format_uses_same_chain(self):
        require_extractor_socket(self)
        self.anchor()
        for uid, kind in enumerate(('docx', 'xlsx', 'pptx'), 1):
            with self.subTest(kind=kind):
                result = run(self.s, config(), mail(office(kind, NEW_IBAN), kind,
                             mid=f'<TEST-{kind}@test>').as_bytes(), uid=uid)
                self.assertEqual(result['signals']['floor'], 'review')
                self.assertEqual(result['action'], 'flag_only')
                self.assertEqual(result['signals']['payment']['unknown_accounts'], [NEW_IBAN])
                self.assertEqual(len(self.s.pending_alerts()), uid)
        self.assertEqual(self.s.pending_escalations(), [])

    def test_extracted_text_never_reaches_model_prompt(self):
        import dataclasses
        require_extractor_socket(self)
        self.anchor()
        original = classify.build_prompt
        prompts = []

        def capture(*args, **kwargs):
            result = original(*args, **kwargs); prompts.append(str(result)); return result

        # 1. Office attachment text MUST NEVER reach the model prompt (even with default share_pdf_text=True).
        with patch.object(classify, 'build_prompt', side_effect=capture):
            run(self.s, config(), mail(office('docx', 'PRIVATE_OFFICE ' + NEW_IBAN), 'docx',
                                       mid='<TEST-office-prompt@test>').as_bytes(), uid=1)
        self.assertEqual(len(prompts), 1)
        self.assertNotIn('PRIVATE_OFFICE', prompts[0])
        self.assertNotIn(NEW_IBAN, prompts[0])

        # 2. Native PDF text MUST NEVER reach the model prompt when share_pdf_text=False (opt-out).
        cfg_no_pdf = dataclasses.replace(config(), llm=dataclasses.replace(config().llm, share_pdf_text=False))
        with patch.object(classify, 'build_prompt', side_effect=capture):
            run(self.s, cfg_no_pdf, mail(pdf('PRIVATE_TEXT ' + NEW_IBAN), 'pdf',
                                         mid='<TEST-pdf-optout@test>').as_bytes(), uid=2)
        self.assertEqual(len(prompts), 2)
        self.assertNotIn('PRIVATE_TEXT', prompts[1])
        self.assertNotIn(NEW_IBAN, prompts[1])

        # 3. Default share_pdf_text=True shares visible PDF text transiently in [PDF-BIJLAGE] and NEVER persists it.
        with patch.object(classify, 'build_prompt', side_effect=capture):
            run(self.s, config(), mail(pdf('PRIVATE_TEXT ' + NEW_IBAN), 'pdf',
                                       mid='<TEST-pdf-transient@test>').as_bytes(), uid=3)
        self.assertEqual(len(prompts), 3)
        self.assertIn('[PDF-BIJLAGE', prompts[2])
        self.assertIn('PRIVATE_TEXT', prompts[2])
        rows = self.s._rows('SELECT decision_evidence FROM mail WHERE mailbox=? AND uid=?', (A, 3))
        self.assertNotIn('PRIVATE_TEXT', str(rows[0]['decision_evidence']))

    def test_repeated_attachment_never_becomes_anchor(self):
        require_extractor_socket(self)
        self.anchor()
        for uid in (1, 2):
            result = run(self.s, config(), mail(pdf(NEW_IBAN),
                         mid=f'<TEST-repeat-{uid}@test>').as_bytes(), uid=uid)
            self.assertEqual(result['signals']['floor'], 'review')
        self.assertEqual([a['iban'] for a in self.s.payment_anchors(SENDER)], [OLD_IBAN])


class Sandbox(unittest.TestCase):
    def setUp(self):
        enabled = patch.dict('os.environ', DOKIMASIA_ATTACHMENT_EXTRACTION='1')
        enabled.start()
        self.addCleanup(enabled.stop)

    def test_aggregate_input_budget(self):
        msg = mail(b'x' * (at.MAX_INPUT - 1))
        for _ in range(2):
            msg.add_attachment(b'x' * (at.MAX_INPUT - 1), maintype='application',
                               subtype='pdf', filename='TEST.pdf')
        with patch.object(channel, 'extract_external', return_value={'status': 'ok', 'text': ''}) as parse:
            _, coverage = at.payment_accounts(msg)
        self.assertEqual(parse.call_count, 2)
        self.assertEqual(coverage[-1]['status'], 'limit')

    def test_mixed_evidence_preserves_existing_body_contract(self):
        body = bills.extract_body_ibans(NEW_IBAN)
        accounts = body + [dict(body[0], source='received_attachment', attachment={'index': 2})]
        p = bills.payment_deviation(accounts, [{'iban': OLD_IBAN}], mailbox=A,
                                    from_addr=SENDER, message_id='<TEST>')
        self.assertEqual(p['source'], 'received_mixed')
        self.assertEqual(at.durable_payment(p)['unknown_accounts'], [NEW_IBAN])

    def test_real_containment(self):
        cmd = at.sandbox_command('pdf')
        cmd[cmd.index('-c') + 1] = '''import os,socket,json
checks={}
for name,path in [('no_secrets','/etc/dokimasia/config.yaml'),('no_etc','/etc/passwd'),('no_host_proc','/proc/1/environ')]:
 try:open(path);checks[name]=False
 except OSError:checks[name]=True
try:open('/usr/TEST-attachment-write','w');checks['readonly']=False
except OSError:checks['readonly']=True
s=socket.socket();s.settimeout(0.3)
try:s.connect(('192.0.2.1',9));checks['offline']=False
except OSError:checks['offline']=True
checks['nonroot']=os.geteuid()!=0
checks['clearenv']='TEST_ATTACHMENT_SECRET' not in os.environ
print(json.dumps(checks))'''
        result = subprocess.run(cmd, capture_output=True, timeout=6,
                                env={'TEST_ATTACHMENT_SECRET': 'TEST'})
        self.assertEqual(result.returncode, 0, result.stderr)
        checks = json.loads(result.stdout)
        self.assertEqual(len(checks), 7)
        self.assertTrue(all(checks.values()), checks)

    def test_real_pdf(self):
        r = at.extract_sandboxed('pdf', pdf(NEW_IBAN))
        self.assertEqual(r['status'], 'ok'); self.assertIn(NEW_IBAN, r['text'])

    def test_invalid_pdf(self):
        self.assertEqual(at.extract_sandboxed('pdf', b'not a pdf')['status'], 'invalid')

    def test_encrypted_pdf(self):
        with pymupdf.open() as d:
            d.new_page()
            data = d.tobytes(encryption=pymupdf.PDF_ENCRYPT_AES_256, owner_pw='TEST', user_pw='TEST')
        self.assertEqual(at.extract_sandboxed('pdf', data)['status'], 'encrypted')

    def test_active_pdf(self):
        with pymupdf.open(stream=pdf(NEW_IBAN), filetype='pdf') as d:
            d.xref_set_key(d.pdf_catalog(), 'OpenAction', '<< /S /JavaScript /JS (app.alert) >>')
            data = d.tobytes()
        self.assertEqual(at.extract_sandboxed('pdf', data)['status'], 'active_content')

    def test_scanned_pdf_is_not_clean(self):
        with pymupdf.open() as d:
            d.new_page(); data = d.tobytes()
        self.assertEqual(at.extract_sandboxed('pdf', data)['status'], 'no_text')

    def test_xml_external_relationship(self):
        data = office('docx', NEW_IBAN, {'word/_rels/document.xml.rels':
              '<Relationships><Relationship TargetMode="External" Target="https://invalid.test/secret"/></Relationships>'})
        self.assertEqual(at.extract_sandboxed('docx', data)['status'], 'external_resource')

    def test_xml_entity_is_refused(self):
        data = office('docx', NEW_IBAN, {'word/custom.xml':
              '<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root>&x;</root>'})
        self.assertEqual(at.extract_sandboxed('docx', data)['status'], 'active_content')

    def test_macro_is_refused(self):
        data = office('docx', NEW_IBAN, {'word/vbaProject.bin': 'not executed'})
        self.assertEqual(at.extract_sandboxed('docx', data)['status'], 'active_content')

    def test_zipbomb_is_bounded(self):
        data = office('docx', 'x' * (17 * 1024 * 1024))
        self.assertEqual(at.extract_sandboxed('docx', data)['status'], 'limit')

    def test_input_limit(self):
        self.assertEqual(at.extract_sandboxed('pdf', b'x' * (at.MAX_INPUT + 1))['status'], 'limit')

    def test_timeout_kills_real_sandbox(self):
        with patch.object(at, 'TIMEOUT', 0):
            self.assertEqual(at.extract_sandboxed('pdf', pdf(NEW_IBAN))['status'], 'timeout')

    def test_legacy_is_not_examined(self):
        _, coverage = at.payment_accounts(mail(b'TEST old office', 'doc'))
        self.assertEqual(coverage[0]['status'], 'unsupported')

    def test_count_limit(self):
        msg = mail(pdf('ordinary'))
        for _ in range(9):
            msg.add_attachment(b'x', maintype='application', subtype='octet-stream', filename='test.doc')
        _, coverage = at.payment_accounts(msg)
        self.assertEqual(coverage[-1]['status'], 'attachment_count_limit')

    def test_sandbox_contract(self):
        cmd = at.sandbox_command('pdf')
        for flag in ('--unshare-all', '--cap-drop', '--clearenv', '--die-with-parent', '--new-session'):
            self.assertIn(flag, cmd)
        self.assertNotIn('/home', cmd); self.assertNotIn('/etc', cmd); self.assertNotIn('/proc', cmd)
        self.assertNotIn('--share-net', cmd)


del SqliteIsolation

if __name__ == '__main__':
    unittest.main(verbosity=2)
