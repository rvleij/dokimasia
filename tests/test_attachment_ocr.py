"""Offline Tesseract OCR sandbox tests (worker, sandbox env, channel schema, findings, retention)."""
from __future__ import annotations

import base64
from email.message import EmailMessage
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import pymupdf

from dokimasia import attachment_channel as channel
from dokimasia import attachment_text as at
from dokimasia import attachment_worker as worker
from dokimasia import bills

ROOT = Path(__file__).resolve().parents[1]
VALID_IBAN = "NL91ABNA0417164300"
OLD_IBAN = "NL02ABNA0123456789"


def _render_png(text: str, *, width: int = 1100, height: int = 180, dpi: int = 150) -> bytes:
    with pymupdf.open() as doc:
        page = doc.new_page(width=width, height=height)
        page.insert_text((40, int(height * 0.6)), text, fontsize=28)
        return page.get_pixmap(dpi=dpi, colorspace=pymupdf.csGRAY, alpha=False).tobytes("png")


def _render_jpeg(text: str, *, width: int = 1100, height: int = 180, dpi: int = 150) -> bytes:
    with pymupdf.open() as doc:
        page = doc.new_page(width=width, height=height)
        page.insert_text((40, int(height * 0.6)), text, fontsize=28)
        return page.get_pixmap(dpi=dpi, colorspace=pymupdf.csGRAY, alpha=False).tobytes("jpeg")


def _scanned_pdf(page_texts: list[str]) -> bytes:
    """Create a PDF whose pages contain only embedded PNG raster images (no text layer)."""
    with pymupdf.open() as out:
        for txt in page_texts:
            png = _render_png(txt)
            page = out.new_page(width=595, height=842)
            page.insert_image(pymupdf.Rect(36, 72, 559, 200), stream=png)
        return out.tobytes(deflate=True)


class _FakeCompletedProcess:
    def __init__(self, returncode: int = 0, stdout: bytes = b""):
        self.returncode = returncode
        self.stdout = stdout


class WorkerOcrUnitTests(unittest.TestCase):
    def test_find_tesseract_prefers_usr_bin_and_falls_back(self):
        with patch.object(worker.os.path, "isfile", return_value=True), \
             patch.object(worker.os, "access", return_value=True):
            self.assertEqual(worker._find_tesseract(), "/usr/bin/tesseract")
        with patch.object(worker.os.path, "isfile", return_value=False), \
             patch.object(worker.shutil, "which", return_value="/usr/local/bin/tesseract"):
            self.assertEqual(worker._find_tesseract(), "/usr/local/bin/tesseract")
        with patch.object(worker.os.path, "isfile", return_value=False), \
             patch.object(worker.shutil, "which", return_value=None):
            self.assertEqual(worker._find_tesseract(), "")

    def test_ocr_langs_and_tessdata_detects_subset(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "eng.traineddata").write_bytes(b"e")
            (Path(tmp) / "nld.traineddata").write_bytes(b"n")
            with patch.dict(os.environ, {"TESSDATA_PREFIX": tmp}, clear=False):
                langs, tdir = worker._ocr_langs_and_tessdata()
            self.assertEqual(langs, "eng+nld")
            self.assertEqual(tdir, tmp)

        with tempfile.TemporaryDirectory() as empty_tmp:
            with patch.dict(os.environ, {"TESSDATA_PREFIX": empty_tmp}, clear=False), \
                 patch.object(worker.glob, "glob", return_value=[]):
                langs, tdir = worker._ocr_langs_and_tessdata()
            self.assertEqual(langs, "eng")
            self.assertEqual(tdir, empty_tmp)

    def test_ocr_pixmap_missing_tesseract_returns_empty_false(self):
        with pymupdf.open(stream=_render_png("Hello"), filetype="png") as doc:
            pix = doc[0].get_pixmap(colorspace=pymupdf.csGRAY, alpha=False)
        with patch.object(worker, "_find_tesseract", return_value=""):
            self.assertEqual(worker._ocr_pixmap(pix), ("", False))

    def test_ocr_pixmap_downscales_oversized_and_pipes_stdin_stdout(self):
        with pymupdf.open() as doc:
            page = doc.new_page(width=3200, height=1600)
            page.insert_text((100, 300), "Oversized image", fontsize=48)
            big_pix = page.get_pixmap(colorspace=pymupdf.csGRAY, alpha=False)
        self.assertGreater(max(big_pix.width, big_pix.height), worker.MAX_OCR_EDGE)

        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            # Confirm piped PNG bytes were downscaled <= MAX_OCR_EDGE
            with pymupdf.open(stream=kwargs["input"], filetype="png") as check_doc:
                r = check_doc[0].rect
                captured["scaled_dims"] = (r.width, r.height)
            return _FakeCompletedProcess(0, b"  Factuur   " + VALID_IBAN.encode() + b"\r\n\r\nhttps://ocr.example/pay  ")

        with tempfile.TemporaryDirectory() as td:
            for lang in ("eng", "nld", "deu"):
                (Path(td) / f"{lang}.traineddata").write_bytes(b"ok")
            with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
                 patch.dict(os.environ, {"TESSDATA_PREFIX": td}, clear=False), \
                 patch.object(worker.subprocess, "run", side_effect=fake_run):
                text, used = worker._ocr_pixmap(big_pix)

        self.assertTrue(used)
        self.assertEqual(text, f"Factuur {VALID_IBAN}\nhttps://ocr.example/pay")
        self.assertEqual(captured["cmd"], ["/usr/bin/tesseract", "stdin", "stdout", "-l", "eng+nld+deu", "--psm", "6"])
        self.assertEqual(captured["kwargs"]["stdout"], subprocess.PIPE)
        self.assertEqual(captured["kwargs"]["stderr"], subprocess.DEVNULL)
        self.assertEqual(captured["kwargs"]["timeout"], worker.OCR_TIMEOUT_S)
        self.assertEqual(captured["kwargs"]["env"]["OMP_THREAD_LIMIT"], "1")
        self.assertEqual(captured["kwargs"]["env"]["TESSDATA_PREFIX"], td)
        self.assertLessEqual(max(captured["scaled_dims"]), worker.MAX_OCR_EDGE)

    def test_ocr_pixmap_caps_text_and_handles_timeout_or_nonzero(self):
        with pymupdf.open(stream=_render_png("Hi"), filetype="png") as doc:
            pix = doc[0].get_pixmap(colorspace=pymupdf.csGRAY, alpha=False)

        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker.subprocess, "run", return_value=_FakeCompletedProcess(0, b"A" * 12_000)):
            text, used = worker._ocr_pixmap(pix)
        self.assertTrue(used)
        self.assertEqual(len(text), worker.MAX_OCR_TEXT)

        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker.subprocess, "run", side_effect=subprocess.TimeoutExpired("tesseract", 3)):
            self.assertEqual(worker._ocr_pixmap(pix), ("", False))

        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker.subprocess, "run", return_value=_FakeCompletedProcess(1, b"err")):
            self.assertEqual(worker._ocr_pixmap(pix), ("", False))

    def test_extract_png_and_jpeg_populate_ocr_fields_and_preserve_empty_text(self):
        fake_ocr = (f"Invoice {VALID_IBAN} https://img-pay.example/p https://other.example/x", True)
        for kind, raw in (("png", _render_png("Invoice")), ("jpeg", _render_jpeg("Invoice"))):
            with self.subTest(kind=kind), patch.object(worker, "_ocr_pixmap", return_value=fake_ocr):
                res = worker.extract(kind, raw)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["text"], "")
            self.assertTrue(res["ocr_used"])
            self.assertIn(VALID_IBAN, res["ocr_text"])
            self.assertEqual(res["ocr_hosts"], ["img-pay.example", "other.example"])

        # Missing tesseract keeps backward-compatible ok result with ocr_used=False
        with patch.object(worker, "_find_tesseract", return_value=""):
            res_no_tess = worker.extract("png", _render_png("Invoice"))
        self.assertEqual(res_no_tess["status"], "ok")
        self.assertEqual(res_no_tess["text"], "")
        self.assertIs(res_no_tess["ocr_used"], False)
        self.assertNotIn("ocr_text", res_no_tess)
        self.assertNotIn("ocr_hosts", res_no_tess)

    def test_extract_scanned_pdf_promotes_no_text_to_ok_and_bounds_pages(self):
        raw = _scanned_pdf(["Page 1 text", "Page 2 text", "Page 3 text"])
        calls = 0

        def fake_ocr(_pix):
            nonlocal calls
            calls += 1
            return (f"Scanned page {calls} {VALID_IBAN} https://scan{calls}.example/doc", True)

        with patch.object(worker, "_ocr_pixmap", side_effect=fake_ocr):
            res = worker.extract("pdf", raw)

        self.assertEqual(calls, worker.MAX_OCR_PAGES)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["text"].strip(), "")
        self.assertTrue(res["ocr_used"])
        self.assertIn("Scanned page 1", res["ocr_text"])
        self.assertIn("Scanned page 2", res["ocr_text"])
        self.assertNotIn("Scanned page 3", res["ocr_text"])
        self.assertEqual(res["ocr_hosts"], ["scan1.example", "scan2.example"])

    def test_extract_text_pdf_skips_ocr_when_selectable_text_sufficient_or_no_images(self):
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((70, 70), "Normal selectable text PDF with plenty of characters above forty chars.")
            long_pdf = doc.tobytes()
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((70, 70), "Short text")
            short_vector_pdf = doc.tobytes()

        for label, raw in (("long_text", long_pdf), ("short_vector_no_images", short_vector_pdf)):
            with self.subTest(label=label), \
                 patch.object(worker, "_ocr_pixmap", side_effect=AssertionError("OCR should not run")):
                res = worker.extract("pdf", raw)
            self.assertEqual(res["status"], "ok")
            self.assertNotIn("ocr_text", res)
            self.assertNotIn("ocr_used", res)


class SandboxEnvAndSchemaTests(unittest.TestCase):
    def test_timeouts_updated(self):
        self.assertEqual(at.TIMEOUT, 8)
        self.assertEqual(channel.DEADLINE, 10)

    def test_sandbox_command_sets_omp_and_optional_tessdata_prefix(self):
        with patch.object(at, "_tessdata_dir", return_value="/usr/share/tesseract-ocr/5/tessdata"):
            cmd = at.sandbox_command("png")
        joined = " ".join(cmd)
        self.assertIn("--setenv OMP_THREAD_LIMIT 1", joined)
        self.assertIn("--setenv TESSDATA_PREFIX /usr/share/tesseract-ocr/5/tessdata", joined)
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--clearenv", cmd)
        self.assertNotIn("--share-net", cmd)

        with patch.object(at, "_tessdata_dir", return_value=""):
            cmd_no_td = at.sandbox_command("png")
        self.assertIn("--setenv OMP_THREAD_LIMIT 1", " ".join(cmd_no_td))
        self.assertNotIn("TESSDATA_PREFIX", cmd_no_td)

    def _roundtrip_external(self, response_obj: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "ext.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        dl = time.monotonic() + 5
                        channel.receive(conn, channel.MAX_INPUT + 16, dl)
                        payload = json.dumps(response_obj).encode("utf-8")
                        channel.send(conn, payload, dl)
                finally:
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()
            with patch.dict(os.environ, {"DOKIMASIA_EXTRACTOR_SOCKET": sock_path}):
                res = channel.extract_external("png", b"\x89PNG" + b"\x00" * 600)
            t.join(timeout=2)
            return res

    def test_extract_external_validates_ocr_schema(self):
        valid = {
            "status": "ok",
            "text": "",
            "qr_hosts": [],
            "ocr_text": f"Invoice {VALID_IBAN}",
            "ocr_hosts": ["example.org"],
            "ocr_used": True,
        }
        self.assertEqual(self._roundtrip_external(valid), valid)

        invalid_cases = [
            ("ocr_text_not_str", dict(valid, ocr_text=123)),
            ("ocr_text_too_long", dict(valid, ocr_text="x" * (channel.MAX_OCR_TEXT + 1))),
            ("ocr_hosts_not_list", dict(valid, ocr_hosts="example.org")),
            ("ocr_hosts_too_many", dict(valid, ocr_hosts=[f"h{i}.example" for i in range(11)])),
            ("ocr_hosts_empty_item", dict(valid, ocr_hosts=[""])),
            ("ocr_hosts_item_too_long", dict(valid, ocr_hosts=["a" * 254])),
            ("ocr_used_not_bool_int", dict(valid, ocr_used=1)),
            ("ocr_used_not_bool_str", dict(valid, ocr_used="true")),
        ]
        for label, bad in invalid_cases:
            with self.subTest(case=label):
                self.assertEqual(self._roundtrip_external(bad), {"status": "invalid_output"})

    def test_extract_sandboxed_validates_ocr_schema(self):
        class _FakeProc:
            def __init__(self, payload_bytes: bytes):
                self._r, self._w = os.pipe()
                self._in_r, self._in_w = os.pipe()
                os.write(self._w, payload_bytes)
                os.close(self._w)
                self.stdin = os.fdopen(self._in_w, "wb", buffering=0)
                self.stdout = os.fdopen(self._r, "rb", buffering=0)
                self.returncode = 0
                self.pid = os.getpid()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                for fh in (self.stdin, self.stdout):
                    try:
                        fh.close()
                    except OSError:
                        pass
                try:
                    os.close(self._in_r)
                except OSError:
                    pass

            def wait(self, timeout=None):
                return 0

        for label, payload in (
            ("ocr_text_too_long", {"status": "ok", "text": "", "ocr_text": "x" * 8001}),
            ("ocr_hosts_too_many", {"status": "ok", "text": "", "ocr_hosts": [f"a{i}.org" for i in range(11)]}),
            ("ocr_used_int", {"status": "ok", "text": "", "ocr_used": 1}),
        ):
            with self.subTest(case=label), \
                 patch.object(at, "sandbox_command", return_value=["true"]), \
                 patch.object(at.subprocess, "Popen", return_value=_FakeProc(json.dumps(payload).encode())):
                self.assertEqual(at.extract_sandboxed("png", b"\x89PNG" + b"\x00" * 600), {"status": "invalid_output"})


class InspectAttachmentsOcrAndRetentionTests(unittest.TestCase):
    def test_inspect_attachments_extracts_ocr_iban_hosts_and_excerpt_from_png_and_pdf(self):
        msg = EmailMessage()
        msg["From"] = "billing@vendor.example"
        msg["To"] = "user@recipient.example"
        msg["Subject"] = "Factuur in bijlage"
        msg.set_content("Zie bijgevoegde factuur.")

        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x01" * 1024
        pdf_bytes = b"%PDF-1.4\n" + b"0" * 1024
        msg.add_attachment(png_bytes, maintype="image", subtype="png", filename="scan.png")
        msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename="scan.pdf")

        def fake_extract(kind, _data):
            if kind == "png":
                return {
                    "status": "ok",
                    "text": "",
                    "qr_hosts": ["qr.example"],
                    "ocr_text": (
                        f"Factuur betaling naar {VALID_IBAN}\n"
                        "Totaal EUR 245,50\n"
                        "Vervaldatum 15-01-2027\n"
                        "https://png-ocr.example/pay"
                    ),
                    "ocr_hosts": ["png-ocr.example"],
                    "ocr_used": True,
                }
            return {
                "status": "ok",
                "text": "",
                "ocr_text": f"Herinnering rekening {OLD_IBAN} https://pdf-ocr.example/login",
                "ocr_hosts": ["pdf-ocr.example"],
                "ocr_used": True,
            }

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=fake_extract):
            accounts, coverage, qr_hosts, findings = at.inspect_attachments(msg)

        # PNG does not create a fake payment coverage entry; PDF does.
        self.assertEqual(len(coverage), 1)
        self.assertEqual(coverage[0]["status"], "ok")
        self.assertEqual(qr_hosts, ["qr.example"])

        # Both OCR IBANs extracted as received_attachment with sha256 provenance
        self.assertEqual(len(accounts), 2)
        ibans = {a["iban"]: a for a in accounts}
        self.assertIn(VALID_IBAN, ibans)
        self.assertIn(OLD_IBAN, ibans)
        self.assertEqual(ibans[VALID_IBAN]["source"], "received_attachment")
        self.assertEqual(ibans[VALID_IBAN]["amount_cents"], 24550)
        self.assertEqual(ibans[VALID_IBAN]["due_date"], "2027-01-15")
        self.assertEqual(len(ibans[VALID_IBAN]["attachment"]["sha256"]), 64)

        # Findings contain transient OCR excerpt, ocr_link_hosts, link_hosts, and ocr_used
        self.assertTrue(findings["ocr_used"])
        self.assertEqual(findings["ocr_link_hosts"], ["pdf-ocr.example", "png-ocr.example"])
        self.assertEqual(findings["link_hosts"], ["pdf-ocr.example", "png-ocr.example"])
        self.assertIn(VALID_IBAN, findings["ocr_text_excerpt"])
        self.assertIn("Herinnering", findings["ocr_text_excerpt"])

        # durable_payment() MUST strip raw OCR attachment IBANs, amounts, and due dates
        payment = bills.payment_deviation(
            accounts,
            [{"iban": OLD_IBAN}],
            mailbox="user@recipient.example",
            from_addr="billing@vendor.example",
            message_id="<ocr-test@vendor.example>",
        )
        self.assertTrue(payment["changed"])
        self.assertEqual(payment["unknown_accounts"], [VALID_IBAN])

        durable = at.durable_payment(payment)
        serialized = json.dumps(durable)
        self.assertNotIn(VALID_IBAN, serialized)
        self.assertNotIn("amount_cents", serialized)
        self.assertNotIn("due_date", serialized)
        self.assertEqual(durable["unknown_accounts"], [])
        self.assertEqual(durable["attachment_unknown_count"], 1)
        self.assertEqual(len(durable["accounts"][0]["attachment"]["sha256"]), 64)

    def test_inspect_attachments_caps_ocr_text_excerpt_at_4000_chars(self):
        msg = EmailMessage()
        msg["From"] = "a@b.example"
        msg["To"] = "c@d.example"
        msg["Subject"] = "Long OCR"
        msg.set_content("See images.")
        for idx in range(2):
            msg.add_attachment(b"\x89PNG\r\n\x1a\n" + bytes([idx + 1]) * 1024,
                               maintype="image", subtype="png", filename=f"p{idx}.png")
        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", return_value={
                 "status": "ok", "text": "", "ocr_text": "Z" * 3500, "ocr_used": True,
             }):
            _acc, _cov, _qr, findings = at.inspect_attachments(msg)
        self.assertEqual(len(findings["ocr_text_excerpt"]), at.MAX_OCR_EXCERPT)

    def test_dockerfile_and_extractor_manifest_invariants(self):
        from dokimasia.integrity import EXTRACTOR_FILES
        self.assertEqual(len(EXTRACTOR_FILES), 6)
        df = (ROOT / "deploy/Dockerfile.extractor").read_text(encoding="utf-8")
        for pkg in ("tesseract-ocr", "tesseract-ocr-eng", "tesseract-ocr-nld", "tesseract-ocr-deu"):
            self.assertIn(pkg, df)


class RealSandboxOcrTests(unittest.TestCase):
    @unittest.skipUnless(worker._find_tesseract(), "tesseract binary not installed in test environment")
    def test_real_bwrap_sandbox_recovers_iban_and_host_from_png_and_scanned_pdf(self):
        png = _render_png(f"Invoice {VALID_IBAN} https://example.org")
        res = at.extract_sandboxed("png", png)
        self.assertEqual(res["status"], "ok", res)
        self.assertIs(res.get("ocr_used"), True, res)
        self.assertTrue(
            VALID_IBAN in res.get("ocr_text", "")
            or any(h == "example.org" for h in list(res.get("ocr_hosts") or ())),
            res,
        )

        pdf_raw = _scanned_pdf([f"Invoice {VALID_IBAN} https://example.org"])
        pdf_res = at.extract_sandboxed("pdf", pdf_raw)
        self.assertEqual(pdf_res["status"], "ok", pdf_res)
        self.assertIs(pdf_res.get("ocr_used"), True, pdf_res)
        self.assertTrue(
            VALID_IBAN in pdf_res.get("ocr_text", "")
            or any(h == "example.org" for h in list(pdf_res.get("ocr_hosts") or ())),
            pdf_res,
        )


class HtmlDataImageOcrTests(unittest.TestCase):
    @staticmethod
    def _html_mail(html_body: str, *, extra_images: tuple[bytes, ...] = ()) -> EmailMessage:
        msg = EmailMessage()
        msg["From"] = "Service <billing@sender.example>"
        msg["To"] = "alice@example.org"
        msg["Subject"] = "Factuur"
        msg.set_content("Zie de HTML-weergave.")
        msg.add_alternative(html_body, subtype="html")
        for idx, raw in enumerate(extra_images):
            msg.add_attachment(raw, maintype="image", subtype="png", filename=f"att{idx}.png")
        return msg

    def test_extracts_img_png_and_css_jpeg_with_long_html_no_word_gate(self):
        png_bytes = b"\x89PNG\r\n\x1a\n" + (b"P" * 700)
        jpg_bytes = b"\xff\xd8\xff\xe0" + (b"J" * 700)
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        jpg_b64 = base64.b64encode(jpg_bytes).decode("ascii")
        long_filler = " ".join(["welkom"] * 300)
        html = (
            f"<html><head><style>.tr{{\u0130:1}}.hero{{background-image:url('data:image/jpeg;base64,{jpg_b64}')}}</style></head>"
            f"<body><p>{long_filler}</p>"
            f"<img src=\"data:image/png;base64,{png_b64}\" alt=\"factuur\">"
            f"</body></html>"
        )
        msg = self._html_mail(html)
        calls: list[tuple[str, bytes]] = []

        def fake_extract(kind: str, data: bytes):
            calls.append((kind, data))
            if kind == "png":
                return {
                    "status": "ok",
                    "text": "",
                    "qr_hosts": ["qr-inline.example"],
                    "ocr_text": f"Totaal 120.00 {VALID_IBAN}",
                    "ocr_hosts": ["ocr-inline.example"],
                    "ocr_used": True,
                }
            return {
                "status": "ok",
                "text": "",
                "ocr_text": "Bel direct +31612345678",
                "ocr_hosts": ["css-inline.example"],
                "ocr_used": True,
            }

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=fake_extract):
            accounts, coverage, qr_hosts, findings = at.inspect_attachments(msg)

        self.assertEqual(coverage, [])
        self.assertEqual([(k, len(d)) for k, d in calls], [("jpeg", len(jpg_bytes)), ("png", len(png_bytes))])
        self.assertEqual(qr_hosts, ["qr-inline.example"])
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["iban"], VALID_IBAN)
        self.assertTrue(accounts[0]["attachment"].get("inline_data_uri"))
        self.assertTrue(findings["ocr_used"])
        self.assertEqual(findings["ocr_link_hosts"], ["css-inline.example", "ocr-inline.example"])
        self.assertIn(VALID_IBAN, findings["ocr_text_excerpt"])

    def test_inline_svg_active_content_and_links_extracted(self):
        svg_raw = b'<svg xmlns="http://www.w3.org/2000/svg"><a href="https://svg-evil.example/pay"/></svg>'
        svg_b64 = base64.b64encode(svg_raw).decode("ascii")
        html = f'<html><body><div style="background: url(data:image/svg+xml;base64,{svg_b64})"></div></body></html>'
        msg = self._html_mail(html)

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", return_value={
                 "status": "active_content",
                 "text": "",
                 "link_hosts": ["svg-evil.example"],
                 "active_reasons": ["svg_script"],
             }) as m_ext:
            accounts, coverage, qr_hosts, findings = at.inspect_attachments(msg)

        self.assertEqual(m_ext.call_count, 1)
        self.assertEqual(m_ext.call_args.args[0], "svg")
        self.assertEqual(findings["svg_link_hosts"], ["svg-evil.example"])
        self.assertEqual(findings["link_hosts"], ["svg-evil.example"])
        self.assertEqual(findings["active_content"], [{"kind": "svg", "reasons": ["svg_script"]}])

    def test_disabled_env_never_extracts_or_calls_sandbox(self):
        png_bytes = b"\x89PNG\r\n\x1a\n" + (b"Z" * 700)
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        msg = self._html_mail(f'<html><body><img src="data:image/png;base64,{png_b64}"></body></html>')
        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "0"}), \
             patch.object(channel, "extract_external") as m_ext:
            accounts, coverage, qr_hosts, findings = at.inspect_attachments(msg)
        m_ext.assert_not_called()
        self.assertEqual((accounts, coverage, qr_hosts), ([], [], []))
        self.assertNotIn("ocr_used", findings)

    def test_dedup_tiny_pixel_skip_cap_and_malformed_data_uri(self):
        tiny_png = b"\x89PNG\r\n\x1a\n" + (b"T" * 100)  # < MIN_QR_IMAGE_BYTES (512)
        dup_png = b"\x89PNG\r\n\x1a\n" + (b"D" * 700)
        imgs = [b"\x89PNG\r\n\x1a\n" + bytes([i + 10]) * 700 for i in range(6)]
        tiny_b64 = base64.b64encode(tiny_png).decode("ascii")
        dup_b64 = base64.b64encode(dup_png).decode("ascii")
        tags = [
            '<img src="data:image/png;base64,!!!NOT_BASE64!!!">',
            '<img src="data:image/gif;base64,R0lGODlhAQABAIAAAAUEBAAAACwAAAAAAQABAAACAkQBADs=">',
            f'<img src="data:image/png;base64,{tiny_b64}">',
            f'<img src="data:image/png;base64,{dup_b64}">',
        ]
        for raw in imgs:
            tags.append(f'<img src="data:image/png;base64,{base64.b64encode(raw).decode("ascii")}">')
        msg = self._html_mail("<html><body>" + "".join(tags) + "</body></html>", extra_images=(dup_png,))
        seen_datas: list[bytes] = []

        def fake_ext(_kind, data):
            seen_datas.append(data)
            return {"status": "ok", "text": "", "ocr_text": "", "ocr_used": False}

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=fake_ext):
            at.inspect_attachments(msg)

        # 1) HTML comes before add_attachment(dup_png): inline scans dup_png + 3 distinct inline images (=4),
        #    and trailing MIME att0.png (dup_png) is skipped via seen_img_hashes.
        self.assertEqual(len(seen_datas), at.MAX_INLINE_DATA_IMAGES)
        self.assertEqual(seen_datas, [dup_png, *imgs[: at.MAX_INLINE_DATA_IMAGES - 1]])

        # 2) When MIME att0.png (dup_png) precedes HTML, duplicate inline dup_png does NOT consume an inline slot,
        #    so all MAX_INLINE_DATA_IMAGES (4) distinct inline PNGs are still extracted (=5 total calls).
        mime_first = EmailMessage()
        mime_first["From"] = "Service <billing@sender.example>"
        mime_first["To"] = "alice@example.org"
        mime_first["Subject"] = "Factuur"
        mime_first.make_mixed()
        mime_first.attach(EmailMessage())
        mime_first.get_payload()[0].add_attachment(dup_png, maintype="image", subtype="png", filename="att0.png")
        html_part = EmailMessage()
        html_part.set_content("<html><body>" + "".join(tags) + "</body></html>", subtype="html")
        mime_first.attach(html_part)
        seen_mime_first: list[bytes] = []

        def fake_ext2(_kind, data):
            seen_mime_first.append(data)
            return {"status": "ok", "text": "", "ocr_text": "", "ocr_used": False}

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=fake_ext2):
            at.inspect_attachments(mime_first)

        self.assertEqual(len(seen_mime_first), 1 + at.MAX_INLINE_DATA_IMAGES)
        self.assertEqual(seen_mime_first[0], dup_png)
        self.assertEqual(seen_mime_first[1:], imgs[: at.MAX_INLINE_DATA_IMAGES])


if __name__ == "__main__":
    unittest.main(verbosity=2)
