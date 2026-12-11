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
        self.assertEqual(res.get("active_reasons"), ["pdf_javascript", "pdf_open_action_active"])

    def test_pdf_benign_open_action_destinations_allowed(self):
        for oa in (
            "[ {page} 0 R /FitH null ]",
            "[ {page} 0 R /Fit ]",
            "[ {page} 0 R /XYZ null null 0 ]",
            "<< /Type /Action /S /GoTo /D [ {page} 0 R /Fit ] >>",
        ):
            with self.subTest(open_action=oa):
                with pymupdf.open() as doc:
                    page = doc.new_page()
                    page.insert_text((70, 70), "Reservation QR pass")
                    doc.xref_set_key(doc.pdf_catalog(), "OpenAction", oa.format(page=page.xref))
                    raw = doc.tobytes()
                res = worker.extract("pdf", raw)
                self.assertEqual(res["status"], "ok")
                self.assertIn("Reservation QR pass", res["text"])

    def test_pdf_indirect_benign_and_active_open_action(self):
        # Indirect benign destination array
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((70, 70), "Benign indirect")
            dest_xref = doc.get_new_xref()
            doc.update_object(dest_xref, f"[ {page.xref} 0 R /FitH null ]")
            doc.xref_set_key(doc.pdf_catalog(), "OpenAction", f"{dest_xref} 0 R")
            benign_raw = doc.tobytes()
        res_ok = worker.extract("pdf", benign_raw)
        self.assertEqual(res_ok["status"], "ok")
        self.assertIn("Benign indirect", res_ok["text"])

        # Indirect active URI action
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((70, 70), "Beacon")
            act_xref = doc.get_new_xref()
            doc.update_object(act_xref, "<< /Type /Action /S /URI /URI (https://evil.example/ping) >>")
            doc.xref_set_key(doc.pdf_catalog(), "OpenAction", f"{act_xref} 0 R")
            bad_raw = doc.tobytes()
        res_bad = worker.extract("pdf", bad_raw)
        self.assertEqual(res_bad["status"], "active_content")
        self.assertEqual(res_bad["active_reasons"], ["pdf_open_action_active"])

    def test_pdf_open_action_goto_with_next_chain_rejected(self):
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((70, 70), "Chained")
            doc.xref_set_key(
                doc.pdf_catalog(),
                "OpenAction",
                f"<< /S /GoTo /D [ {page.xref} 0 R /Fit ] /Next << /S /URI /URI (https://evil.example) >> >>",
            )
            raw = doc.tobytes()
        res = worker.extract("pdf", raw)
        self.assertEqual(res["status"], "active_content")
        self.assertEqual(res["active_reasons"], ["pdf_open_action_active"])

    def test_pdf_name_token_boundaries_no_subset_font_or_url_false_positives(self):
        # Subset font names like /AAAAAA+Arial and URLs containing /JS or /AA must not trigger
        raw = _pdf_with_link("https://cdn.example/JS/AA/manual", text="Invoice body")
        with pymupdf.open(stream=raw, filetype="pdf") as doc:
            extra_xref = doc.get_new_xref()
            doc.update_object(extra_xref, "<< /Type /Font /BaseFont /AAAAAA+Arial /FontName /AAAAHO+Nunito-Bold >>")
            patched = doc.tobytes()
        res = worker.extract("pdf", patched)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["link_hosts"], ["cdn.example"])

    def test_pdf_granular_active_constructs_and_hex_obfuscation(self):
        cases = [
            ("Launch", "<< /S /Launch /F (cmd.exe) >>", ["pdf_launch", "pdf_open_action_active"]),
            ("URI_OA", "<< /S /URI /URI (https://evil.example/x) >>", ["pdf_open_action_active"]),
            ("SubmitForm", "<< /S /SubmitForm /F (https://evil.example/f) >>", ["pdf_open_action_active", "pdf_submit_form"]),
            ("GoToR", "<< /S /GoToR /F (\\\\\\\\evil\\\\share\\\\x.pdf) >>", ["pdf_open_action_active", "pdf_remote_goto"]),
            ("GoToE", "<< /S /GoToE /D [ 0 /Fit ] >>", ["pdf_open_action_active", "pdf_remote_goto"]),
        ]
        for label, oa_dict, expected in cases:
            with self.subTest(case=label):
                with pymupdf.open() as doc:
                    doc.new_page().insert_text((70, 70), "Test")
                    doc.xref_set_key(doc.pdf_catalog(), "OpenAction", oa_dict)
                    raw = doc.tobytes()
                res = worker.extract("pdf", raw)
                self.assertEqual(res["status"], "active_content")
                self.assertEqual(res["active_reasons"], expected)

        # Page /AA (real Additional Actions), /XFA, /RichMedia, and hex-escaped /J#61vaScript
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((70, 70), "Event")
            doc.xref_set_key(page.xref, "AA", "<< /O << /S /URI /URI (https://evil.example) >> >>")
            aa_raw = doc.tobytes()
        self.assertEqual(worker.extract("pdf", aa_raw)["active_reasons"], ["pdf_additional_action"])

        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "Form")
            doc.xref_set_key(doc.pdf_catalog(), "AcroForm", "<< /XFA 1 0 R >>")
            xfa_raw = doc.tobytes()
        self.assertEqual(worker.extract("pdf", xfa_raw)["active_reasons"], ["pdf_xfa"])

        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "Media")
            m_xref = doc.get_new_xref()
            doc.update_object(m_xref, "<< /Subtype /RichMedia >>")
            rm_raw = doc.tobytes()
        self.assertEqual(worker.extract("pdf", rm_raw)["active_reasons"], ["pdf_rich_media"])

        # Direct token decoder checks for hex-escaped PDF names and malformed strings
        toks, malf = worker._pdf_name_tokens("<< /S /J#61vaScript /#41#41 << >> /URI (https://a/JS) >>")
        self.assertFalse(malf)
        self.assertIn("/JavaScript", toks)
        self.assertIn("/AA", toks)
        self.assertNotIn("/JS", toks)
        _t, bad_malf = worker._pdf_name_tokens("<< /Info (unclosed string >>")
        self.assertTrue(bad_malf)

    def test_pdf_embedded_xml_einvoice_allowed_and_risky_embedded_blocked(self):
        # Benign Factur-X XML e-invoice (including application/octet-stream subtype like Hetzner)
        xml_invoice = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100">'
            b'<rsm:ExchangedDocument><ID>INV-2026-1</ID></rsm:ExchangedDocument>'
            b'</rsm:CrossIndustryInvoice>'
        )
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "Invoice total 10.00 EUR")
            doc.embfile_add("factur-x.xml", xml_invoice, filename="factur-x.xml")
            for x in range(1, doc.xref_length()):
                if doc.xref_get_key(x, "Type") == ("name", "/EmbeddedFile"):
                    doc.xref_set_key(x, "Subtype", "/application#2Foctet-stream")
            raw_xml = doc.tobytes()
        res_xml = worker.extract("pdf", raw_xml)
        self.assertEqual(res_xml["status"], "ok")
        self.assertIn("Invoice total", res_xml["text"])

        # Risky embedded payloads MUST all fail closed as pdf_embedded_file_risky
        risky_cases = [
            ("html_file", "login.html", b"<html><script>steal()</script></html>", None),
            ("js_file", "run.js", b"alert(1)", None),
            ("exe_file", "payload.exe", b"MZ\x90\x00", None),
            ("xxe_xml", "factur-x.xml", b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>', None),
            ("xhtml_as_xml", "invoice.xml", b'<html xmlns="http://www.w3.org/1999/xhtml"><body>hi</body></html>', None),
            ("svg_as_xml", "invoice.xml", b'<svg xmlns="http://www.w3.org/2000/svg"><text>hi</text></svg>', None),
            ("script_tag_xml", "invoice.xml", b'<Invoice><script>alert(1)</script></Invoice>', None),
            ("event_attr_xml", "invoice.xml", b'<Invoice onload="evil()"/>', None),
            ("html_subtype", "factur-x.xml", xml_invoice, "/text#2Fhtml"),
        ]
        for label, fname, payload, subtype in risky_cases:
            with self.subTest(risky=label):
                with pymupdf.open() as doc:
                    doc.new_page().insert_text((70, 70), "See attached")
                    doc.embfile_add(fname, payload, filename=fname)
                    if subtype:
                        for x in range(1, doc.xref_length()):
                            if doc.xref_get_key(x, "Type") == ("name", "/EmbeddedFile"):
                                doc.xref_set_key(x, "Subtype", subtype)
                    raw_bad = doc.tobytes()
                res_bad = worker.extract("pdf", raw_bad)
                self.assertEqual(res_bad["status"], "active_content")
                self.assertEqual(res_bad["active_reasons"], ["pdf_embedded_file_risky"])

        # FileAttachment annotation smuggling must fail closed
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "Annot")
            a_xref = doc.get_new_xref()
            doc.update_object(a_xref, "<< /Type /Annot /Subtype /FileAttachment >>")
            raw_annot = doc.tobytes()
        res_annot = worker.extract("pdf", raw_annot)
        self.assertEqual(res_annot["status"], "active_content")
        self.assertEqual(res_annot["active_reasons"], ["pdf_embedded_file_risky"])

    def test_pdf_embedded_file_smuggling_and_xml_pi_evasion_blocked(self):
        xml_invoice = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<Invoice><ID>INV-1</ID></Invoice>'
        )

        # 1. Benign PDF/A-3 with Catalog /AF -> Filespec with /EF << /F N 0 R /UF N 0 R >>
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "ZUGFeRD invoice")
            stream_xref = doc.get_new_xref()
            doc.update_object(stream_xref, "<< /Type /EmbeddedFile /Subtype /text#2Fxml >>")
            doc.update_stream(stream_xref, xml_invoice)
            fs_xref = doc.get_new_xref()
            doc.update_object(
                fs_xref,
                f"<< /Type /Filespec /F (factur-x.xml) /UF (factur-x.xml) /AFRelationship /Alternative "
                f"/EF << /F {stream_xref} 0 R /UF {stream_xref} 0 R >> >>",
            )
            doc.xref_set_key(
                doc.pdf_catalog(),
                "Names",
                f"<< /EmbeddedFiles << /Names [ (factur-x.xml) {fs_xref} 0 R ] >> >>",
            )
            doc.xref_set_key(doc.pdf_catalog(), "AF", f"[ {fs_xref} 0 R ]")
            raw_zugferd = doc.tobytes()
        res_zug = worker.extract("pdf", raw_zugferd)
        self.assertEqual(res_zug["status"], "ok")
        self.assertIn("ZUGFeRD invoice", res_zug["text"])

        # 2. Standalone /AF smuggling without /Type /Filespec or /Type /EmbeddedFile
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "AF only")
            evil_s = doc.get_new_xref()
            doc.update_object(evil_s, "<< >>")
            doc.update_stream(evil_s, b"<html><script>alert(1)</script></html>")
            evil_fs = doc.get_new_xref()
            doc.update_object(evil_fs, f"<< /F (evil.html) /EF << /F {evil_s} 0 R >> >>")
            doc.xref_set_key(doc.pdf_catalog(), "AF", f"[ {evil_fs} 0 R ]")
            raw_af_only = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_af_only)["active_reasons"], ["pdf_embedded_file_risky"])

        # 3. Decoy benign XML in /Names + second malicious /AF attachment
        with pymupdf.open(stream=raw_zugferd, filetype="pdf") as doc:
            evil_s = doc.get_new_xref()
            doc.update_object(evil_s, "<< >>")
            doc.update_stream(evil_s, b"MZ\x90\x00")
            evil_fs = doc.get_new_xref()
            doc.update_object(evil_fs, f"<< /F (drop.exe) /EF << /F {evil_s} 0 R >> >>")
            doc.xref_set_key(doc.pdf_catalog(), "AF", f"[ {evil_fs} 0 R ]")
            raw_decoy_af = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_decoy_af)["active_reasons"], ["pdf_embedded_file_risky"])

        # 4. /EF differential: /F points to benign XML while /UF points to evil HTML
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "EF diff")
            good_s = doc.get_new_xref()
            doc.update_object(good_s, "<< /Type /EmbeddedFile >>")
            doc.update_stream(good_s, xml_invoice)
            evil_s = doc.get_new_xref()
            doc.update_object(evil_s, "<< >>")
            doc.update_stream(evil_s, b"<html><script>pwn()</script></html>")
            fs_xref = doc.get_new_xref()
            doc.update_object(
                fs_xref,
                f"<< /Type /Filespec /F (factur-x.xml) /UF (factur-x.xml) "
                f"/EF << /F {good_s} 0 R /UF {evil_s} 0 R >> >>",
            )
            doc.xref_set_key(
                doc.pdf_catalog(),
                "Names",
                f"<< /EmbeddedFiles << /Names [ (factur-x.xml) {fs_xref} 0 R ] >> >>",
            )
            raw_ef_diff = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_ef_diff)["active_reasons"], ["pdf_embedded_file_risky"])

        # 5. /EF with /DOS alternative stream
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "EF DOS")
            good_s = doc.get_new_xref()
            doc.update_object(good_s, "<< /Type /EmbeddedFile >>")
            doc.update_stream(good_s, xml_invoice)
            evil_s = doc.get_new_xref()
            doc.update_object(evil_s, "<< >>")
            doc.update_stream(evil_s, b"MZ\x90\x00")
            fs_xref = doc.get_new_xref()
            doc.update_object(
                fs_xref,
                f"<< /Type /Filespec /F (factur-x.xml) /EF << /F {good_s} 0 R /DOS {evil_s} 0 R >> >>",
            )
            doc.xref_set_key(
                doc.pdf_catalog(),
                "Names",
                f"<< /EmbeddedFiles << /Names [ (factur-x.xml) {fs_xref} 0 R ] >> >>",
            )
            raw_ef_dos = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_ef_dos)["active_reasons"], ["pdf_embedded_file_risky"])

        # 6. /RF Related Files and /Collection Portfolio
        with pymupdf.open(stream=raw_zugferd, filetype="pdf") as doc:
            evil_s = doc.get_new_xref()
            doc.update_object(evil_s, "<< >>")
            doc.update_stream(evil_s, b"MZ\x90\x00")
            doc.xref_set_key(doc.pdf_catalog(), "RF", f"<< /F [ (evil.exe) {evil_s} 0 R ] >>")
            raw_rf = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_rf)["active_reasons"], ["pdf_embedded_file_risky"])

        with pymupdf.open(stream=raw_zugferd, filetype="pdf") as doc:
            doc.xref_set_key(doc.pdf_catalog(), "Collection", "<< /Type /Collection >>")
            raw_coll = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_coll)["active_reasons"], ["pdf_embedded_file_risky"])

        # 7. Embedded stream omitting /Type /EmbeddedFile with /Subtype /text#2Fhtml
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "No type")
            s_xref = doc.get_new_xref()
            doc.update_object(s_xref, "<< /Subtype /text#2Fhtml >>")
            doc.update_stream(s_xref, xml_invoice)
            fs_xref = doc.get_new_xref()
            doc.update_object(
                fs_xref,
                f"<< /Type /Filespec /F (factur-x.xml) /EF << /F {s_xref} 0 R >> >>",
            )
            doc.xref_set_key(
                doc.pdf_catalog(),
                "Names",
                f"<< /EmbeddedFiles << /Names [ (factur-x.xml) {fs_xref} 0 R ] >> >>",
            )
            raw_no_type = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_no_type)["active_reasons"], ["pdf_embedded_file_risky"])

        # 8. Mismatched Names tree key ("evil.exe") vs filename ("factur-x.xml")
        with pymupdf.open() as doc:
            doc.new_page().insert_text((70, 70), "Bad name")
            doc.embfile_add("evil.exe", xml_invoice, filename="factur-x.xml")
            raw_bad_name = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_bad_name)["active_reasons"], ["pdf_embedded_file_risky"])

        # 9. Active XML constructs: xml-stylesheet PI, XInclude, XSLT, data: URI
        for label, bad_xml in (
            ("xml_stylesheet_pi", b'<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="https://evil.example/p.xsl"?><Invoice/>'),
            ("xinclude_ns", b'<Invoice xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></Invoice>'),
            ("xslt_ns", b'<Invoice xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:value-of select="1"/></Invoice>'),
            ("data_svg_attr", b'<Invoice ref="data:image/svg+xml;base64,PHN2Zy8+"/>'),
        ):
            with self.subTest(bad_xml=label):
                with pymupdf.open() as doc:
                    doc.new_page().insert_text((70, 70), "XML")
                    doc.embfile_add("factur-x.xml", bad_xml, filename="factur-x.xml")
                    raw_x = doc.tobytes()
                res_x = worker.extract("pdf", raw_x)
                self.assertEqual(res_x["status"], "active_content")
                self.assertEqual(res_x["active_reasons"], ["pdf_embedded_file_risky"])

        # 10. Extra /AF Filespec aliasing the same benign stream with non-.xml filename
        with pymupdf.open(stream=raw_zugferd, filetype="pdf") as doc:
            # Find the benign stream xref
            s_xref = next(
                x for x in range(1, doc.xref_length())
                if doc.xref_get_key(x, "Type") == ("name", "/EmbeddedFile")
            )
            alias_fs = doc.get_new_xref()
            doc.update_object(alias_fs, f"<< /Type /Filespec /F (evil.html) /EF << /F {s_xref} 0 R >> >>")
            doc.xref_set_key(doc.pdf_catalog(), "AF", f"[ {alias_fs} 0 R ]")
            raw_af_alias = doc.tobytes()
        self.assertEqual(worker.extract("pdf", raw_af_alias)["active_reasons"], ["pdf_embedded_file_risky"])

        # 11. Duplicate /EF in Filespec, duplicate /F inside /EF, and duplicate /Subtype (raw MuPDF last-key-wins)
        def _build_raw_pdf(objs: list[bytes]) -> bytes:
            buf = bytearray(b"%PDF-1.4\n")
            offsets = [0]
            for idx, body in enumerate(objs, 1):
                offsets.append(len(buf))
                buf += f"{idx} 0 obj\n".encode() + body + b"\nendobj\n"
            xref_pos = len(buf)
            buf += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
            for off in offsets[1:]:
                buf += f"{off:010d} 00000 n \n".encode()
            buf += f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
            return bytes(buf)

        xml_stream = (
            f"<< /Type /EmbeddedFile /Subtype /text#2Fxml /Length {len(xml_invoice)} >>\nstream\n".encode()
            + xml_invoice + b"\nendstream"
        )
        evil_payload = b"MZ\x90\x00evil"
        evil_stream = f"<< /Length {len(evil_payload)} >>\nstream\n".encode() + evil_payload + b"\nendstream"
        cat_with_names = b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [ (factur-x.xml) 4 0 R ] >> >> >>"
        pages_obj = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
        page_obj = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"

        # 11a: duplicate /EF in Filespec
        dup_ef_pdf = _build_raw_pdf([
            cat_with_names, pages_obj, page_obj,
            b"<< /Type /Filespec /F (evil.exe) /F (factur-x.xml) /EF << /F 6 0 R >> /EF << /F 5 0 R >> >>",
            xml_stream, evil_stream,
        ])
        self.assertEqual(worker.extract("pdf", dup_ef_pdf)["active_reasons"], ["pdf_embedded_file_risky"])

        # 11b: duplicate /F inside inline /EF
        dup_f_pdf = _build_raw_pdf([
            cat_with_names, pages_obj, page_obj,
            b"<< /Type /Filespec /F (factur-x.xml) /EF << /F 6 0 R /F 5 0 R >> >>",
            xml_stream, evil_stream,
        ])
        self.assertEqual(worker.extract("pdf", dup_f_pdf)["active_reasons"], ["pdf_embedded_file_risky"])

        # 11c: duplicate /F inside indirect /EF
        dup_ind_ef_pdf = _build_raw_pdf([
            cat_with_names, pages_obj, page_obj,
            b"<< /Type /Filespec /F (factur-x.xml) /EF 7 0 R >>",
            xml_stream, evil_stream,
            b"<< /F 6 0 R /F 5 0 R >>",
        ])
        self.assertEqual(worker.extract("pdf", dup_ind_ef_pdf)["active_reasons"], ["pdf_embedded_file_risky"])

        # 11d: duplicate /Subtype on embedded file stream
        dup_subtype_stream = (
            f"<< /Type /EmbeddedFile /Subtype /text#2Fhtml /Subtype /text#2Fxml /Length {len(xml_invoice)} >>\nstream\n".encode()
            + xml_invoice + b"\nendstream"
        )
        dup_sub_pdf = _build_raw_pdf([
            cat_with_names, pages_obj, page_obj,
            b"<< /Type /Filespec /F (factur-x.xml) /EF << /F 5 0 R >> >>",
            dup_subtype_stream,
        ])
        self.assertEqual(worker.extract("pdf", dup_sub_pdf)["active_reasons"], ["pdf_embedded_file_risky"])

    def test_pdf_duplicate_open_action_corrupt_xref_and_extra_actions_blocked(self):
        # Duplicate /OpenAction keys (first-key-wins JS masked by second benign /Fit or null)
        base_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R "
            b"/OpenAction << /S /JavaScript /JS (app.alert(1)) >> "
            b"/OpenAction [ 3 0 R /Fit ] >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
            b"xref\n0 4\n"
            b"0000000000 65535 f \n"
            b"0000000009 00000 n \n"
            b"0000000135 00000 n \n"
            b"0000000192 00000 n \n"
            b"trailer << /Size 4 /Root 1 0 R >>\nstartxref\n268\n%%EOF\n"
        )
        res_dup_fit = worker.extract("pdf", base_pdf)
        self.assertEqual(res_dup_fit["status"], "active_content")
        self.assertIn("pdf_open_action_active", res_dup_fit["active_reasons"])

        res_dup_null = worker.extract("pdf", base_pdf.replace(b"/OpenAction [ 3 0 R /Fit ]", b"/OpenAction null"))
        self.assertEqual(res_dup_null["status"], "active_content")
        self.assertIn("pdf_open_action_active", res_dup_null["active_reasons"])

        # Corrupt object raising RuntimeError must fail closed as pdf_malformed_object
        corrupt_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
            b"4 0 obj << /S /JavaScript /JS (app.alert(1)) endobj\n"
            b"xref\n0 5\n"
            b"0000000000 65535 f \n"
            b"0000000009 00000 n \n"
            b"0000000058 00000 n \n"
            b"0000000115 00000 n \n"
            b"0000000191 00000 n \n"
            b"trailer << /Size 5 /Root 1 0 R >>\nstartxref\n245\n%%EOF\n"
        )
        res_corrupt = worker.extract("pdf", corrupt_pdf)
        self.assertEqual(res_corrupt["status"], "active_content")
        self.assertEqual(res_corrupt["active_reasons"], ["pdf_malformed_object"])

        # Free/deleted xref slot returning "null" must not false-positive
        free_slot_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
            b"xref\n0 5\n"
            b"0000000000 65535 f \n"
            b"0000000009 00000 n \n"
            b"0000000058 00000 n \n"
            b"0000000115 00000 n \n"
            b"0000000000 00001 f \n"
            b"trailer << /Size 5 /Root 1 0 R >>\nstartxref\n191\n%%EOF\n"
        )
        res_free = worker.extract("pdf", free_slot_pdf)
        self.assertEqual(res_free["status"], "no_text")

        # Standalone /ImportData, /Rendition, /RichMediaExecute
        for token, expected in (
            ("/ImportData", ["pdf_submit_form"]),
            ("/Rendition", ["pdf_rich_media"]),
            ("/RichMediaExecute", ["pdf_rich_media"]),
        ):
            with self.subTest(token=token):
                with pymupdf.open() as doc:
                    doc.new_page().insert_text((70, 70), "Action")
                    ax = doc.get_new_xref()
                    doc.update_object(ax, f"<< /Type /Action /S {token} >>")
                    raw_a = doc.tobytes()
                res_a = worker.extract("pdf", raw_a)
                self.assertEqual(res_a["status"], "active_content")
                self.assertEqual(res_a["active_reasons"], expected)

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
        self.assertEqual(act_res["active_reasons"], ["pdf_javascript", "pdf_open_action_active"])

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
