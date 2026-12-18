"""Portable acceptance tests for the shared attachment inspection limits."""
import base64
from email.message import EmailMessage
import json
import os
import unittest
from unittest.mock import patch

from dokimasia import attachment_channel as channel, attachment_text as attachments
from dokimasia import attachment_worker as worker


def html_part(data):
    part = EmailMessage()
    payload = base64.b64encode(data).decode('ascii')
    part.set_content(f'<img src="data:image/png;base64,{payload}">', subtype='html')
    return part


class ExtractionBudgetTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, DOKIMASIA_ATTACHMENT_EXTRACTION='1'))

    def test_deadline_preserves_completed_findings_and_stops_before_next_decode(self):
        msg = EmailMessage()
        msg.make_mixed()
        msg.attach(html_part(b'x' * 600))
        msg.add_attachment(b'plain', maintype='application', subtype='pdf')
        clock = self.enterContext(patch.object(attachments.time, 'monotonic', return_value=0))

        def extract(kind, data):
            clock.return_value = attachments.MESSAGE_BUDGET_S
            return {'status': 'ok', 'qr_hosts': ['example.org'], 'text': ''}

        with patch.object(channel, 'extract_external', side_effect=extract) as send:
            _, coverage, hosts, _ = attachments.inspect_attachments(msg)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(hosts, ['example.org'])
        self.assertEqual(coverage, [{'index': 2, 'status': 'budget_exceeded'}])

    def test_last_request_inherits_remaining_deadline(self):
        msg = EmailMessage()
        msg.add_attachment(b'plain', maintype='application', subtype='pdf')
        with patch.object(attachments, 'MESSAGE_BUDGET_S', 5), \
                patch.object(attachments.time, 'monotonic', return_value=2), \
                patch.object(channel, 'extract_external', return_value={'status': 'timeout'}) as send:
            _, coverage, _, _ = attachments.inspect_attachments(msg)
        send.assert_called_once_with('pdf', b'plain', deadline=7)
        self.assertEqual(coverage[0]['status'], 'timeout')

    def test_separate_document_and_image_allowances_are_preserved(self):
        msg = EmailMessage()
        for i in range(attachments.MAX_ATTACHMENTS):
            msg.add_attachment(bytes([i]) * 650, maintype='image', subtype='png')
            msg.add_attachment(b'content', maintype='application', subtype='pdf')
        with patch.object(channel, 'extract_external', return_value={'status': 'ok', 'text': ''}) as send:
            _, coverage, _, _ = attachments.inspect_attachments(msg)
        self.assertEqual(send.call_count, attachments.MAX_ATTACHMENTS * 2)
        self.assertEqual([item['status'] for item in coverage], ['ok'] * attachments.MAX_ATTACHMENTS)

    def test_regular_and_inline_images_and_documents_share_bytes(self):
        msg = EmailMessage()
        msg.make_mixed()
        msg.attach(html_part(b'x' * 600))
        msg.add_attachment(b'y' * 600, maintype='image', subtype='png')
        msg.add_attachment(b'z' * 600, maintype='application', subtype='pdf')
        with patch.object(attachments, 'MAX_TOTAL', 1200), \
                patch.object(channel, 'extract_external', return_value={'status': 'ok', 'text': ''}) as send:
            _, coverage, _, _ = attachments.inspect_attachments(msg)
        self.assertEqual(send.call_count, 2)
        self.assertEqual(coverage, [{'index': 3, 'status': 'limit'}])

    def test_html_budget_is_shared_across_body_parts(self):
        msg = EmailMessage()
        msg.make_mixed()
        msg.attach(html_part(b'x' * 600))
        msg.attach(html_part(b'y' * 600))
        size = len(msg.get_payload()[0].get_payload(decode=True))
        with patch.object(attachments, 'MAX_HTML_DATA_SCAN_BYTES', size), \
                patch.object(channel, 'extract_external', return_value={'status': 'ok', 'text': ''}) as send:
            _, coverage, _, _ = attachments.inspect_attachments(msg)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(coverage, [{'index': 2, 'status': 'limit'}])

    def test_failed_image_inspection_has_redacted_coverage(self):
        msg = EmailMessage()
        msg.make_mixed()
        msg.attach(html_part(b'x' * 600))
        msg.add_attachment(b'y' * 600, maintype='image', subtype='png', filename='private.png')
        with patch.object(channel, 'extract_external', return_value={'status': 'invalid_output'}):
            _, coverage, _, _ = attachments.inspect_attachments(msg)
        self.assertEqual(coverage, [{'index': i, 'status': 'invalid_output'} for i in (1, 2)])

    def test_too_many_inline_items_reported_once(self):
        msg = EmailMessage()
        parts = [html_part(bytes([i]) * 600).get_content() for i in range(10)]
        msg.set_content(''.join(parts), subtype='html')
        with patch.object(channel, 'extract_external', return_value={'status': 'ok', 'text': ''}) as send:
            _, coverage, _, _ = attachments.inspect_attachments(msg)
        self.assertEqual(send.call_count, attachments.MAX_INLINE_DATA_IMAGES)
        self.assertEqual(coverage, [{'index': 0, 'status': 'image_count_limit'}])


class ResultSchemaTests(unittest.TestCase):
    def test_validate_consistent_output(self):
        for result in ({'status': 'timeout'}, {'status': 'timeout', 'text': '', 'ocr_timed_out': True},
                       {'status': 'timeout', 'text': '\n\n', 'ocr_timed_out': True},
                       {'status': 'ok', 'text': 'partial', 'ocr_timed_out': True}, {'status': 'ok', 'text': ''},
                       {'status': 'active_content', 'active_reasons': ['svg_script']},
                       {'status': 'external_resource', 'link_hosts': ['example.org']}):
            self.assertEqual(channel.decode_result(json.dumps(result).encode()), result)

    def test_reject_invalid_output_without_returning_raw_fields(self):
        for result in ([], {'status': []}, {'status': 'unrecognized'}, {'status': 'ok'},
                       {'status': 'ok', 'text': '', 'ocr_hosts': ['not a domain']},
                       {'status': 'ok', 'text': '', 'active_reasons': ['svg_script']},
                       {'status': 'ok', 'text': '', 'extra': 'untrusted'},
                       {'status': 'timeout', 'text': 'untrusted'},
                       {'status': 'timeout', 'text': 'untrusted', 'ocr_timed_out': True}):
            with self.subTest(result=result):
                self.assertEqual(channel.decode_result(json.dumps(result).encode()), {'status': 'invalid_output'})
        self.assertEqual(channel.decode_result(b'not JSON'), {'status': 'invalid_output'})
        self.assertEqual(channel.decode_result(b'{"status":"limit","status":"ok","text":""}'),
                         {'status': 'invalid_output'})

    def test_expired_budget_does_not_open_socket(self):
        with patch.object(channel.socket, 'socket') as connect:
            self.assertEqual(channel.extract_external('pdf', b'x', deadline=0), {'status': 'timeout'})
        connect.assert_not_called()

    def test_render_dimensions_bounded_before_allocating(self):
        self.assertEqual(worker._page_dpi(595, 842), 150)
        for width, height in ((4096, 4096), (60000, 300), (400, 90000)):
            dpi = worker._page_dpi(width, height)
            self.assertLessEqual(max(width, height) * dpi / 72, worker.MAX_IMAGE_DIM)
