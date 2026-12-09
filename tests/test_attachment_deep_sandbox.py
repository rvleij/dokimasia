"""Deep sandbox attachment inspection tests (PDF URI, SVG, ICS, Office .rels)."""
from __future__ import annotations

import io
import json
import os
import unittest
import zipfile
from email.message import EmailMessage
from unittest.mock import patch

import pymupdf

from dokimasia import attachment_channel as channel
from dokimasia import attachment_server as server
from dokimasia import attachment_text as at
from dokimasia import attachment_worker as worker


def _pdf_with_link(uri: str, text: str = "") -> bytes:
    with pymupdf.open() as doc:
        page = doc.new_page()
        if text:
            page.insert_text((70, 70), text)
        page.insert_link({
            "kind": pymupdf.LINK_URI,
            "from": pymupdf.Rect(50, 50, 220, 100),
            "uri": uri,
        })
        return doc.tobytes()


def _pdf_active_js() -> bytes:
    with pymupdf.open() as doc:
        page = doc.new_page()
        page.insert_text((70, 70), "Invoice notice")
        doc.xref_set_key(doc.pdf_catalog(), "OpenAction", "<< /S /JavaScript /JS (app.alert(1)) >>")
        return doc.tobytes()


def _docx_with_rels(rels_xml: str, rels_path: str = "word/_rels/document.xml.rels",
                    body_text: str = "Quarterly report") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", f"<root><t>{body_text}</t></root>")
        zf.writestr(rels_path, rels_xml)
    return buf.getvalue()


class ExtractHttpHostsTests(unittest.TestCase):
    def test_extract_http_hosts_normalizes_dedups_and_bounds(self):
        urls = [
            "https://PHISH.EXAMPLE./login?a=1",
            "http://sub.docs.example:8080/view,",
            "javascript:alert(1)",
            "mailto:user@mail.example",
            "https://localhost/internal",
            "https://phish.example/other",
        ]
        self.assertEqual(worker._extract_http_hosts(urls), ["phish.example", "sub.docs.example"])

    def test_extract_http_hosts_respects_max_limit(self):
        urls = [f"https://h{i:02d}.example/path" for i in range(30)]
        hosts = worker._extract_http_hosts(urls)
        self.assertEqual(len(hosts), worker.MAX_LINK_HOSTS)
        self.assertEqual(hosts, sorted(hosts))


class WorkerDirectTests(unittest.TestCase):
    def test_pdf_uri_annotation_extracted_even_without_text(self):
        raw = _pdf_with_link("https://phish.example/verify", text="")
        res = worker.extract("pdf", raw)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res.get("link_hosts"), ["phish.example"])

    def test_pdf_active_object_returns_reason(self):
        res = worker.extract("pdf", _pdf_active_js())
        self.assertEqual(res["status"], "active_content")
        self.assertEqual(res.get("active_reasons"), ["pdf_active_object"])

    def test_svg_weaponized_constructs(self):
        cases = [
            (
                b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                ["svg_script"],
            ),
            (
                b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect/></svg>',
                ["svg_event_handler"],
            ),
            (
                b'<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>hi</div></foreignObject></svg>',
                ["svg_foreign_object"],
            ),
            (
                b'<svg xmlns="http://www.w3.org/2000/svg"><a href=" \tjavascript:alert(1)"><text>Go</text></a></svg>',
                ["svg_dangerous_uri"],
            ),
            (
                b'<svg xmlns="http://www.w3.org/2000/svg"><a href="vbscript:msgbox(1)"/></svg>',
                ["svg_dangerous_uri"],
            ),
            (
                b'<svg xmlns="http://www.w3.org/2000/svg"><a href="data:text/html;base64,PHNjcmlwdD4="/></svg>',
                ["svg_dangerous_uri"],
            ),
            (
                b'<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>',
                ["svg_xml_entity"],
            ),
        ]
        for payload, expected_reasons in cases:
            with self.subTest(expected=expected_reasons):
                res = worker.extract("svg", payload)
                self.assertEqual(res["status"], "active_content")
                self.assertEqual(res.get("active_reasons"), expected_reasons)

    def test_svg_weaponized_also_surfaces_external_link_hosts(self):
        payload = (
            b'<svg xmlns="http://www.w3.org/2000/svg" onclick="steal()">'
            b'<a href="https://evil.example/drop"><text>Open</text></a></svg>'
        )
        res = worker.extract("svg", payload)
        self.assertEqual(res["status"], "active_content")
        self.assertEqual(res["active_reasons"], ["svg_event_handler"])
        self.assertEqual(res["link_hosts"], ["evil.example"])

    def test_svg_clean_external_link_and_text(self):
        payload = (
            b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
            b'<title>Shared Document</title>'
            b'<a href="https://docs.example/view"><text>View <tspan>file</tspan></text></a>'
            b'<image xlink:href="https://cdn.example/preview.png"/>'
            b'</svg>'
        )
        res = worker.extract("svg", payload)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["link_hosts"], ["cdn.example", "docs.example"])
        self.assertIn("Shared Document", res["text"])
        self.assertIn("View", res["text"])

    def test_svg_node_bomb_hits_limit(self):
        nodes = b"<g/>" * (worker.MAX_XML_NODES + 5)
        payload = b"<svg>" + nodes + b"</svg>"
        res = worker.extract("svg", payload)
        self.assertEqual(res, {"status": "limit"})

    def test_ics_folded_lines_and_escaped_fields(self):
        ics = (
            "BEGIN:VCALENDAR\r\n"
            "VERSION:2.0\r\n"
            "BEGIN:VEVENT\r\n"
            "SUMMARY:Sync\\, Q4\\; Review\r\n"
            "DESCRIPTION;LANGUAGE=en:Join here\\nhttps://meet.ex\r\n"
            " ample/room/42\r\n"
            "LOCATION:https://calendar.example/loc\r\n"
            "ORGANIZER;CN=\"Team: Ops\":mailto:ops@sender.example\r\n"
            "END:VEVENT\r\n"
            "END:VCALENDAR\r\n"
        ).encode("utf-8")
        res = worker.extract("ics", ics)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["link_hosts"], ["calendar.example", "meet.example"])
        self.assertIn("Sync, Q4; Review", res["text"])
        self.assertIn("Join here\nhttps://meet.example/room/42", res["text"])

    def test_ics_malformed_returns_invalid(self):
        res = worker.extract("ics", b"NOT A CALENDAR FILE")
        self.assertEqual(res, {"status": "invalid"})

    def test_office_external_hyperlink_preserves_external_resource_and_hosts(self):
        rels = (
            '<Relationships>'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
            'TargetMode="External" Target="https://evil.example/doc"/>'
            '</Relationships>'
        )
        res = worker.extract("docx", _docx_with_rels(rels))
        self.assertEqual(res["status"], "external_resource")
        self.assertEqual(res["link_hosts"], ["evil.example"])

    def test_office_remote_template_returns_active_content(self):
        rels = (
            '<Relationships>'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            'TargetMode="External" Target="https://template.example/payload.dotm"/>'
            '</Relationships>'
        )
        res = worker.extract("docx", _docx_with_rels(rels, "word/_rels/settings.xml.rels"))
        self.assertEqual(res["status"], "active_content")
        self.assertEqual(res["active_reasons"], ["office_remote_template"])
        self.assertEqual(res["link_hosts"], ["template.example"])

    def test_office_dangerous_target_scheme_returns_active_content(self):
        rels = (
            '<Relationships>'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" '
            'TargetMode="External" Target="ms-msdt:/id PCWDiagnostic /skip force"/>'
            '</Relationships>'
        )
        res = worker.extract("docx", _docx_with_rels(rels))
        self.assertEqual(res["status"], "active_content")
        self.assertEqual(
            res["active_reasons"],
            ["office_dangerous_target", "office_remote_template"],
        )


class RealSandboxTests(unittest.TestCase):
    def test_sandbox_pdf_uri_and_active(self):
        uri_res = at.extract_sandboxed("pdf", _pdf_with_link("https://phish.example/auth", "Click"))
        self.assertEqual(uri_res["status"], "ok")
        self.assertEqual(uri_res["link_hosts"], ["phish.example"])

        act_res = at.extract_sandboxed("pdf", _pdf_active_js())
        self.assertEqual(act_res["status"], "active_content")
        self.assertEqual(act_res["active_reasons"], ["pdf_active_object"])

    def test_sandbox_svg_clean_weaponized_and_bomb(self):
        clean = b'<svg xmlns="http://www.w3.org/2000/svg"><a href="https://docs.example/view"><text>Doc</text></a></svg>'
        r_clean = at.extract_sandboxed("svg", clean)
        self.assertEqual(r_clean["status"], "ok")
        self.assertEqual(r_clean["link_hosts"], ["docs.example"])

        weapon = (
            b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()">'
            b'<script>alert(1)</script><foreignObject/><a href="javascript:alert(2)"/></svg>'
        )
        r_weap = at.extract_sandboxed("svg", weapon)
        self.assertEqual(r_weap["status"], "active_content")
        self.assertEqual(
            r_weap["active_reasons"],
            ["svg_dangerous_uri", "svg_event_handler", "svg_foreign_object", "svg_script"],
        )

        bomb = b"<svg>" + (b"<g/>" * (worker.MAX_XML_NODES + 2)) + b"</svg>"
        self.assertEqual(at.extract_sandboxed("svg", bomb)["status"], "limit")

    def test_sandbox_ics_valid_and_invalid(self):
        ics = (
            b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n"
            b"SUMMARY:Board Call\r\n"
            b"URL:https://meet.ex\r\n ample/join\r\n"
            b"END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        r_ok = at.extract_sandboxed("ics", ics)
        self.assertEqual(r_ok["status"], "ok")
        self.assertEqual(r_ok["link_hosts"], ["meet.example"])
        self.assertEqual(at.extract_sandboxed("ics", b"broken")["status"], "invalid")

    def test_sandbox_office_hyperlink_and_remote_template(self):
        hyperlink = _docx_with_rels(
            '<Relationships><Relationship TargetMode="External" Target="https://evil.example/x"/></Relationships>'
        )
        r_ext = at.extract_sandboxed("docx", hyperlink)
        self.assertEqual(r_ext["status"], "external_resource")
        self.assertEqual(r_ext["link_hosts"], ["evil.example"])

        follina = _docx_with_rels(
            '<Relationships><Relationship TargetMode="External" Target="ms-msdt:/id PCWDiagnostic"/></Relationships>'
        )
        r_act = at.extract_sandboxed("docx", follina)
        self.assertEqual(r_act["status"], "active_content")
        self.assertEqual(r_act["active_reasons"], ["office_dangerous_target"])

    def test_server_allowlist_includes_svg_and_ics(self):
        src = server.__file__
        with open(src, encoding="utf-8") as fh:
            code = fh.read()
        self.assertIn("b'svg'", code)
        self.assertIn("b'ics'", code)


class InspectAttachmentsAggregationTests(unittest.TestCase):
    def _build_multi_attachment_mail(self) -> EmailMessage:
        msg = EmailMessage()
        msg["From"] = "sender@sender.example"
        msg["To"] = "user@recipient.example"
        msg["Subject"] = "Meeting and files"
        msg.set_content("See attachments.")

        # Inline text/calendar part (no Content-Disposition: attachment, no filename)
        ics_body = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n"
            "SUMMARY:Call NL00TEST0123456789\r\n"
            "DESCRIPTION:Join https://meet.example/call\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        msg.add_alternative(ics_body, subtype="calendar")

        # PDF with clickable URI annotation
        msg.add_attachment(
            _pdf_with_link("https://phish.example/doc", "SECRET_PDF_TEXT"),
            maintype="application", subtype="pdf", filename="invoice.pdf",
        )
        # Weaponized SVG with external link
        svg_bytes = (
            b'<svg xmlns="http://www.w3.org/2000/svg" onload="evil()">'
            b'<a href="https://svg-host.example/go"><text>SECRET_SVG_TEXT</text></a></svg>'
        )
        msg.add_attachment(
            svg_bytes, maintype="image", subtype="svg+xml", filename="diagram.svg",
        )
        # Office docx with remote template
        docx_bytes = _docx_with_rels(
            '<Relationships><Relationship '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            'TargetMode="External" Target="https://office-host.example/t.dotm"/></Relationships>',
            body_text="SECRET_DOCX_TEXT",
        )
        msg.add_attachment(
            docx_bytes,
            maintype="application",
            subtype="vnd.openxmlformats-officedocument.wordprocessingml.document",
            filename="memo.docx",
        )
        return msg

    def test_inspect_attachments_end_to_end_real_sandbox(self):
        msg = self._build_multi_attachment_mail()
        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=at.extract_sandboxed):
            accounts, coverage, qr_hosts, findings = at.inspect_attachments(msg)

        self.assertEqual(accounts, [])
        self.assertEqual(qr_hosts, [])
        self.assertEqual(len(coverage), 4)
        self.assertEqual(findings["ics_link_hosts"], ["meet.example"])
        self.assertEqual(findings["pdf_uri_hosts"], ["phish.example"])
        self.assertEqual(findings["svg_link_hosts"], ["svg-host.example"])
        self.assertEqual(findings["office_link_hosts"], ["office-host.example"])
        self.assertEqual(
            findings["link_hosts"],
            ["meet.example", "office-host.example", "phish.example", "svg-host.example"],
        )
        self.assertEqual(
            findings["active_content"],
            [
                {"kind": "svg", "reasons": ["svg_event_handler"]},
                {"kind": "docx", "reasons": ["office_remote_template"]},
            ],
        )
        # Zero raw text or filenames persisted in coverage or findings
        serialized = json.dumps({"coverage": coverage, "findings": findings})
        for secret in ("SECRET_PDF_TEXT", "SECRET_SVG_TEXT", "SECRET_DOCX_TEXT", "invoice.pdf", "diagram.svg", "memo.docx"):
            self.assertNotIn(secret, serialized)

    def test_inspect_attachments_disabled_gate_performs_zero_extraction(self):
        msg = self._build_multi_attachment_mail()
        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "0"}), \
             patch.object(channel, "extract_external", side_effect=AssertionError("extractor contacted")), \
             patch.object(at, "extract_sandboxed", side_effect=AssertionError("sandbox called")):
            accounts, coverage, qr_hosts, findings = at.inspect_attachments(msg)

        self.assertEqual(accounts, [])
        self.assertEqual(qr_hosts, [])
        self.assertTrue(coverage)
        self.assertTrue(all(item["status"] == "disabled" for item in coverage))
        self.assertEqual(
            findings,
            {
                "link_hosts": [],
                "pdf_uri_hosts": [],
                "svg_link_hosts": [],
                "ics_link_hosts": [],
                "office_link_hosts": [],
                "active_content": [],
            },
        )

    def test_inline_svg_and_extension_fallback_inspected(self):
        msg = EmailMessage()
        msg["From"] = "sender@sender.example"
        msg["To"] = "user@recipient.example"
        msg["Subject"] = "Inline graphic and calendar"
        msg.set_content("Hello")
        msg.add_alternative(
            b'<svg xmlns="http://www.w3.org/2000/svg"><a href="https://inline-svg.example/x"><text>Hi</text></a></svg>',
            maintype="image", subtype="svg+xml",
        )
        msg.add_attachment(
            b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nURL:https://ext-ics.example/e\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            maintype="application", subtype="octet-stream", filename="invite.ics",
        )
        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=at.extract_sandboxed):
            accounts, coverage, _qr, findings = at.inspect_attachments(msg)
        self.assertEqual(accounts, [])
        self.assertEqual(len(coverage), 2)
        self.assertEqual(findings["svg_link_hosts"], ["inline-svg.example"])
        self.assertEqual(findings["ics_link_hosts"], ["ext-ics.example"])
        self.assertEqual(findings["link_hosts"], ["ext-ics.example", "inline-svg.example"])

    def test_extract_sandboxed_rejects_unknown_kind(self):
        self.assertEqual(at.extract_sandboxed("exe", b"MZ"), {"status": "unsupported"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
