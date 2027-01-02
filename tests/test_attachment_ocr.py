"""Offline Tesseract OCR sandbox tests (worker, sandbox env, channel schema, findings, retention)."""
from __future__ import annotations

import base64
from email.message import EmailMessage
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import pymupdf

from dokimasia import attachment_channel as channel
from dokimasia import attachment_server as server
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
        self.assertEqual(captured["cmd"], ["/usr/bin/tesseract", "stdin", "stdout", "-l", "eng+nld+deu", "--oem", "1", "--psm", "6"])
        self.assertEqual(captured["kwargs"]["stdout"], subprocess.PIPE)
        self.assertEqual(captured["kwargs"]["stderr"], subprocess.DEVNULL)
        self.assertEqual(captured["kwargs"]["timeout"], worker.OCR_TIMEOUT_S)
        self.assertEqual(captured["kwargs"]["env"]["OMP_THREAD_LIMIT"], "1")
        self.assertEqual(captured["kwargs"]["env"]["TESSDATA_PREFIX"], td)
        self.assertLessEqual(max(captured["scaled_dims"]), worker.MAX_OCR_EDGE)

    def test_ocr_langs_and_tessdata_respects_env_and_falls_back(self):
        with tempfile.TemporaryDirectory() as td:
            for lang in ("eng", "nld", "deu"):
                (Path(td) / f"{lang}.traineddata").write_bytes(b"ok")
            with patch.dict(os.environ, {"TESSDATA_PREFIX": td, "DOKIMASIA_OCR_LANGS": ""}, clear=False):
                self.assertEqual(worker._ocr_langs_and_tessdata(), ("eng+nld+deu", td))
            with patch.dict(os.environ, {"TESSDATA_PREFIX": td, "DOKIMASIA_OCR_LANGS": "deu+eng"}, clear=False):
                self.assertEqual(worker._ocr_langs_and_tessdata(), ("deu+eng", td))
            with patch.dict(os.environ, {"TESSDATA_PREFIX": td, "DOKIMASIA_OCR_LANGS": " deu , ENG , fra , deu "}, clear=False):
                self.assertEqual(worker._ocr_langs_and_tessdata(), ("deu+eng", td))
            with patch.dict(os.environ, {"TESSDATA_PREFIX": td, "DOKIMASIA_OCR_LANGS": "fra+spa"}, clear=False):
                self.assertEqual(worker._ocr_langs_and_tessdata(), ("eng+nld+deu", td))

    def test_ocr_french_traineddata_is_detected_and_selectable(self):
        with tempfile.TemporaryDirectory() as td:
            for lang in ("eng", "nld", "deu", "fra"):
                (Path(td) / f"{lang}.traineddata").write_bytes(b"ok")
            with patch.dict(os.environ, {"TESSDATA_PREFIX": td, "DOKIMASIA_OCR_LANGS": ""}, clear=False):
                self.assertEqual(worker._ocr_langs_and_tessdata(), ("eng+nld+deu+fra", td))
            with patch.dict(os.environ, {"TESSDATA_PREFIX": td, "DOKIMASIA_OCR_LANGS": "fra+eng"}, clear=False):
                self.assertEqual(worker._ocr_langs_and_tessdata(), ("fra+eng", td))

    def test_ocr_pixmap_caps_text_and_handles_timeout_or_nonzero(self):
        with pymupdf.open(stream=_render_png("Hi"), filetype="png") as doc:
            pix = doc[0].get_pixmap(colorspace=pymupdf.csGRAY, alpha=False)

        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker.subprocess, "run", return_value=_FakeCompletedProcess(0, b"A" * 12_000)):
            text, used = worker._ocr_pixmap(pix)
        self.assertTrue(used)
        self.assertEqual(len(text), worker.MAX_OCR_TEXT)

        captured_kw: dict = {}

        def fake_timeout(_cmd, **kwargs):
            captured_kw.update(kwargs)
            raise subprocess.TimeoutExpired("tesseract", kwargs.get("timeout", 3))

        s_to: dict = {}
        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker.subprocess, "run", side_effect=fake_timeout):
            self.assertEqual(worker._ocr_pixmap(pix, timeout=1.5, status_out=s_to), ("", False))
        self.assertTrue(s_to.get("timed_out"))
        self.assertEqual(captured_kw.get("timeout"), 1.5)

        for rc in (-signal.SIGXCPU, 128 + signal.SIGXCPU):
            s_cpu: dict = {}
            with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
                 patch.object(worker.subprocess, "run", return_value=_FakeCompletedProcess(rc, b"")):
                self.assertEqual(worker._ocr_pixmap(pix, status_out=s_cpu), ("", False))
            self.assertTrue(s_cpu.get("timed_out"))

        s_err: dict = {}
        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker.subprocess, "run", return_value=_FakeCompletedProcess(1, b"err")):
            self.assertEqual(worker._ocr_pixmap(pix, status_out=s_err), ("", False))
        self.assertNotIn("timed_out", s_err)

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
        self.assertNotIn("ocr_timed_out", res_no_tess)

    def test_extract_png_smooth_downscales_to_max_ocr_edge(self):
        raw_pix = pymupdf.Pixmap(pymupdf.csGRAY, pymupdf.IRect(0, 0, 2500, 1250), False)
        raw_pix.clear_with(255)
        raw_pix.set_dpi(72, 72)
        png_big = raw_pix.tobytes("png")
        seen_dims: list[tuple[int, int]] = []

        def capture_ocr(pix):
            seen_dims.append((pix.width, pix.height))
            return ("Scanned text", True)

        with patch.object(worker, "_ocr_pixmap", side_effect=capture_ocr):
            res = worker.extract("png", png_big)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(seen_dims, [(worker.MAX_OCR_EDGE, 1000)])

    def test_extract_png_and_pdf_report_ocr_timed_out_explicitly(self):
        # PNG timeout keeps status='ok' and decoded qr_hosts, while setting ocr_timed_out=True.
        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker, "_ocr_langs_and_tessdata", return_value=("eng", "")), \
             patch.object(worker, "_qr_hosts_from_pixmap", return_value=["qr.example"]), \
             patch.object(worker.subprocess, "run", side_effect=subprocess.TimeoutExpired("tesseract", 12)):
            png_res = worker.extract("png", _render_png("Blocked text"))
        self.assertEqual(png_res["status"], "ok")
        self.assertIs(png_res["ocr_used"], False)
        self.assertIs(png_res["ocr_timed_out"], True)
        self.assertEqual(png_res["qr_hosts"], ["qr.example"])

        # PDF: page 1 succeeds, page 2 hits timeout -> status='ok', preserves page 1 OCR, ocr_timed_out=True.
        two_page_pdf = _scanned_pdf(["Page 1 invoice", "Page 2 terms"])
        pdf_call = 0

        def fake_subproc_pdf(*_a, **_kw):
            nonlocal pdf_call
            pdf_call += 1
            if pdf_call == 1:
                return _FakeCompletedProcess(0, f"Page 1 {VALID_IBAN}".encode("utf-8"))
            raise subprocess.TimeoutExpired("tesseract", 3)

        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker, "_ocr_langs_and_tessdata", return_value=("eng", "")), \
             patch.object(worker.subprocess, "run", side_effect=fake_subproc_pdf):
            diagnostics = {}
            partial_res = worker.extract("pdf", two_page_pdf, diagnostics=diagnostics)
        pages = diagnostics['pages']
        self.assertEqual([(p['page_no'], p['outcome']) for p in pages], [(1, 'ok'), (2, 'timeout')])
        self.assertEqual(pages[0]['ocr_chars'], len(partial_res['ocr_text']))
        self.assertEqual(pages[1]['ocr_chars'], 0)
        self.assertNotIn(VALID_IBAN, json.dumps(diagnostics))
        self.assertEqual(partial_res["status"], "ok")
        self.assertIs(partial_res["ocr_used"], True)
        self.assertIs(partial_res["ocr_timed_out"], True)
        self.assertIn(VALID_IBAN, partial_res["ocr_text"])

        # PDF: total OCR budget exhausted before page 2 runs -> skips doomed page 2 cleanly.
        ticks = iter([100.0, 100.0, 114.6])
        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker, "_ocr_langs_and_tessdata", return_value=("eng", "")), \
             patch.object(worker.time, "monotonic", side_effect=lambda: next(ticks, 120.0)), \
             patch.object(worker.subprocess, "run", return_value=_FakeCompletedProcess(0, b"Page 1 only")) as m_sub:
            budget_res = worker.extract("pdf", two_page_pdf)
        self.assertEqual(m_sub.call_count, 1)
        self.assertEqual(budget_res["status"], "ok")
        self.assertIs(budget_res["ocr_used"], True)
        self.assertIs(budget_res["ocr_timed_out"], True)
        self.assertEqual(budget_res["ocr_text"], "Page 1 only")

        # PDF: all OCR pages time out with no selectable text/QR/links -> status='timeout', ocr_timed_out=True.
        with patch.object(worker, "_find_tesseract", return_value="/usr/bin/tesseract"), \
             patch.object(worker, "_ocr_langs_and_tessdata", return_value=("eng", "")), \
             patch.object(worker.subprocess, "run", side_effect=subprocess.TimeoutExpired("tesseract", 12)):
            all_to_res = worker.extract("pdf", _scanned_pdf(["Only scan"]))
        self.assertEqual(all_to_res["status"], "timeout")
        self.assertIs(all_to_res["ocr_timed_out"], True)
        self.assertNotIn("ocr_used", all_to_res)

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
        self.assertEqual(worker.OCR_TIMEOUT_S, 12)
        self.assertEqual(worker.OCR_TOTAL_TIMEOUT_S, 15)
        self.assertEqual(at.TIMEOUT, 18)
        self.assertEqual(channel.DEADLINE, 25)
        self.assertEqual(at.MESSAGE_BUDGET_S, 35)
        self.assertTrue(
            worker.OCR_TIMEOUT_S
            < worker.OCR_TOTAL_TIMEOUT_S
            < at.TIMEOUT
            < channel.DEADLINE
            < at.MESSAGE_BUDGET_S
        )

    def test_sandbox_command_sets_omp_and_optional_tessdata_prefix(self):
        with patch.object(at, "_tessdata_dir", return_value="/usr/share/tesseract-ocr/5/tessdata"), \
             patch.dict(os.environ, {"DOKIMASIA_OCR_LANGS": ""}, clear=False):
            cmd = at.sandbox_command("png")
        joined = " ".join(cmd)
        self.assertIn("--setenv OMP_THREAD_LIMIT 1", joined)
        self.assertIn("--setenv TESSDATA_PREFIX /usr/share/tesseract-ocr/5/tessdata", joined)
        self.assertNotIn("DOKIMASIA_OCR_LANGS", cmd)
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--clearenv", cmd)
        self.assertNotIn("--share-net", cmd)

        with patch.object(at, "_tessdata_dir", return_value=""), \
             patch.dict(os.environ, {"DOKIMASIA_OCR_LANGS": "fra"}, clear=False):
            cmd_no_td = at.sandbox_command("png")
        self.assertIn("--setenv OMP_THREAD_LIMIT 1", " ".join(cmd_no_td))
        self.assertNotIn("TESSDATA_PREFIX", cmd_no_td)
        self.assertIn("--setenv DOKIMASIA_OCR_LANGS fra", " ".join(cmd_no_td))

        with patch.object(at, "_tessdata_dir", return_value="/usr/share/tesseract-ocr/5/tessdata"), \
             patch.dict(os.environ, {"DOKIMASIA_OCR_LANGS": " deu , eng , fra , bogus "}, clear=False):
            cmd_langs = at.sandbox_command("png")
        self.assertIn("--setenv DOKIMASIA_OCR_LANGS deu+eng+fra", " ".join(cmd_langs))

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
            "ocr_timed_out": True,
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
            ("ocr_timed_out_not_bool_int", dict(valid, ocr_timed_out=1)),
            ("ocr_timed_out_not_bool_str", dict(valid, ocr_timed_out="true")),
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
            ("ocr_timed_out_int", {"status": "ok", "text": "", "ocr_timed_out": 1}),
            ("ocr_timed_out_str", {"status": "ok", "text": "", "ocr_timed_out": "yes"}),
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
        for pkg in ("tesseract-ocr", "tesseract-ocr-eng", "tesseract-ocr-nld", "tesseract-ocr-deu", "tesseract-ocr-fra"):
            self.assertIn(pkg, df)


class RealSandboxOcrTests(unittest.TestCase):
    @unittest.skipUnless(worker._find_tesseract(), "tesseract binary not installed in test environment")
    def test_real_bwrap_sandbox_uses_french_ocr(self):
        with patch.dict(os.environ, {"DOKIMASIA_OCR_LANGS": "fra"}, clear=False):
            if worker._ocr_langs_and_tessdata()[0] != "fra":
                self.skipTest("French traineddata not installed")
            result = at.extract_sandboxed("png", _render_png("Vérification de sécurité"))
        self.assertEqual(result["status"], "ok", result)
        self.assertTrue(result.get("ocr_used"), result)
        self.assertIn("sécurité", result.get("ocr_text", "").casefold())

    @unittest.skipUnless(worker._find_tesseract(), "tesseract binary not installed in test environment")
    def test_real_bwrap_sandbox_recovers_iban_and_host_from_png_and_scanned_pdf(self):
        png = _render_png(f"Invoice {VALID_IBAN} https://example.org")
        diagnostics = {}
        res = at.extract_sandboxed("png", png, diagnostics=diagnostics)
        self.assertEqual(res["status"], "ok", res)
        page, = diagnostics['pages']
        self.assertEqual(page['outcome'], 'ok')
        self.assertEqual(page['ocr_chars'], len(res['ocr_text']))
        self.assertGreater(page['width'], 0)
        self.assertGreater(page['height'], 0)
        self.assertGreater(page['ocr_ms'], 0)
        self.assertNotIn(VALID_IBAN, json.dumps(diagnostics))
        self.assertNotIn('example.org', json.dumps(diagnostics))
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


class AttachmentDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, DOKIMASIA_ATTACHMENT_EXTRACTION='1'))
        self.events = []

        def capture(stage, status, duration_ms, **fields):
            self.events.append((stage, status, duration_ms, fields))

        token = channel.telemetry_callback.set(capture)
        self.addCleanup(channel.telemetry_callback.reset, token)
        self.page = dict(page_no=1, render_ms=3, ocr_ms=7, ocr_chars=0, width=500, height=800,
                         outcome='cpu_limit', ocr_langs='eng+nld+deu+fra')
        self.stats = dict(pages=[self.page], qr_failed=False, links_failed=True)
        self.timing = dict(lock_wait_ms=5, exec_ms=30, total_ms=35)

    def test_bad_optional_record_never_replaces_extraction_result(self):
        result = {'status': 'timeout', 'ocr_timed_out': True, 'text': ''}
        body = json.dumps(result).encode()
        extras = [b'not-json', b'{"a":1,"a":2}', b' ' * 1025, b'[]',
                  json.dumps(dict(self.stats, pages=[self.page] * 3)).encode(),
                  json.dumps(dict(self.stats, qr_failed=1)).encode(),
                  json.dumps(dict(self.stats, secret='secret')).encode()]
        for field in (dict(ocr_ms=True), dict(ocr_ms=-1), dict(width=4097), dict(ocr_chars=8001),
                      dict(render_ms='1'), dict(outcome='secret'), dict(ocr_langs='eng+eng'),
                      dict(ocr_langs='secret'), dict(page_no=3), dict(stderr='secret')):
            extras.append(json.dumps(dict(self.stats, pages=[dict(self.page, **field)])).encode())
        for extra in extras:
            with self.subTest(extra=extra):
                diagnostics = {}
                self.assertEqual(channel.decode_frame(body + b'\x1e' + extra, diagnostics), result)
                self.assertEqual(diagnostics, {})
        good = json.dumps(self.stats).encode()
        diagnostics = {}
        self.assertEqual(channel.decode_frame(body + b'\x1e' + good, diagnostics), result)
        self.assertEqual(diagnostics, self.stats)
        self.assertEqual(channel.decode_frame(b'{"status":"ok","extra":1}\x1e' + good, {}),
                         {'status': 'invalid_output'})
        self.assertEqual(channel.decode_result(body + b'\x1e' + good), {'status': 'invalid_output'})

    def test_v1_fallback_only_for_explicit_refusal_and_no_replay_after_timeout(self):
        with patch.object(channel.socket, 'socket'), patch.object(channel, 'send') as send, \
                patch.object(channel, 'receive', side_effect=[
                    b'{"status":"invalid_request"}', b'{"status":"ok","text":""}', TimeoutError,
                ]):
            self.assertEqual(channel.extract_external('docx', b'test', diagnostics={})['status'], 'ok')
            self.assertEqual(channel.extract_external('docx', b'test', diagnostics={})['status'], 'timeout')
        calls = send.call_args_list
        self.assertEqual([c.args[1] for c in calls], [b'DOCX\ntest', b'docx\ntest', b'DOCX\ntest'])
        self.assertEqual(calls[0].args[2], calls[1].args[2])

    def test_callback_includes_successful_images_and_only_bounded_fields(self):
        msg = EmailMessage()
        msg.add_attachment(b'a' * 600, maintype='image', subtype='png', filename='secret.png')
        msg.add_attachment(b'b', maintype='application', subtype='octet-stream', filename='secret.p7s')
        msg.add_attachment(b'c', maintype='application', subtype='secret', filename='secret.unknown')
        result = dict(status='ok', text='secret', ocr_timed_out=True, qr_hosts=['secret.example'])
        wire = json.dumps(result).encode() + b'\x1e' + json.dumps({**self.stats, **self.timing}).encode()
        with patch.object(channel.socket, 'socket'), patch.object(channel, 'receive', return_value=wire):
            _, coverage, qr_hosts, _ = at.inspect_attachments(msg)
        self.assertEqual(qr_hosts, ['secret.example'])
        self.assertEqual([c.get('mime_bucket') for c in coverage], [None, 'signature', 'other'])
        self.assertNotIn('secret', json.dumps(self.events))
        self.assertEqual([(e[0], e[1], e[3]['attachment_no']) for e in self.events], [
            ('attachment', 'ok', 1), ('ocr_page', 'cpu_limit', 1), ('attachment', 'unsupported', 2),
            ('attachment', 'unsupported', 3)])
        self.assertEqual(self.events[1][2], 10)
        first = self.events[0][3]
        self.assertEqual(first['ocr_fail_reason'], 'cpu_limit')
        self.assertTrue(first['links_failed'])
        self.assertEqual(first['size_bytes'], 600)
        self.assertEqual(first['lock_wait_ms'], 5)
        self.assertEqual(first['ocr_langs'], 'eng+nld+deu+fra')

    def test_disconnected_reply_and_recorder_exception_do_not_invent_ocr(self):
        msg = EmailMessage()
        msg.add_attachment(b'a' * 600, maintype='image', subtype='png')
        with patch.object(channel.socket, 'socket'), patch.object(channel, 'receive', side_effect=OSError):
            original = at.inspect_attachments(msg)
            token = channel.telemetry_callback.set(lambda *a, **k: 1 / 0)
            try:
                self.assertEqual(at.inspect_attachments(msg), original)
            finally:
                channel.telemetry_callback.reset(token)
        event, = self.events
        self.assertEqual(event[1], 'extractor_unavailable')
        self.assertEqual(set(event[3]), {'size_bytes', 'attachment_no', 'kind'})

    def test_no_binary_nonzero_and_render_failure_are_separate(self):
        png = _render_png('Synthetic')
        for path, rc, expected in (('', 0, 'no_binary'), ('tesseract', 1, 'rc_nonzero'),
                                   ('tesseract', -signal.SIGXCPU, 'cpu_limit')):
            info = {}
            with patch.object(worker, '_find_tesseract', return_value=path), \
                    patch.object(worker.subprocess, 'run', return_value=_FakeCompletedProcess(rc)):
                self.assertEqual(worker.extract('png', png, diagnostics=info)['status'], 'ok')
            self.assertEqual(info['pages'][0]['outcome'], expected)
        pdf = _scanned_pdf(['Synthetic'])
        with patch.object(pymupdf.Page, 'get_pixmap', side_effect=RuntimeError('secret')), \
                patch.object(pymupdf.Page, 'get_links', side_effect=RuntimeError('secret')):
            worker.extract('pdf', pdf, diagnostics=info)
        self.assertEqual(info['pages'][0]['outcome'], 'render_err')
        self.assertTrue(info['links_failed'] and info['qr_failed'])
        self.assertNotIn('secret', json.dumps(info))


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

    def test_inline_html_prioritizes_svg_and_largest_images_when_exceeding_cap(self):
        small_imgs = [b"\x89PNG\r\n\x1a\n" + bytes([i + 1]) * 700 for i in range(4)]
        big_png = b"\x89PNG\r\n\x1a\n" + (b"B" * 25_000)
        svg_raw = b'<svg xmlns="http://www.w3.org/2000/svg"><text>hi</text></svg>'

        tags = [f'<img src="data:image/png;base64,{base64.b64encode(r).decode("ascii")}">' for r in small_imgs]
        tags.append(f'<img src="data:image/png;base64,{base64.b64encode(big_png).decode("ascii")}">')
        tags.append(f'<img src="data:image/svg+xml;base64,{base64.b64encode(svg_raw).decode("ascii")}">')
        html = "<html><body>" + "".join(tags) + "</body></html>"

        picked = at._extract_html_data_images(html, max_images=4)
        self.assertEqual(len(picked), 4)
        self.assertEqual([item[0] for item in picked], ["svg", "png", "png", "png"])
        self.assertEqual(picked[0][1], svg_raw)
        self.assertEqual(picked[1][1], big_png)
        self.assertEqual([item[1] for item in picked[2:]], small_imgs[:2])

        # When <= cap, exact document order is preserved even if larger images appear later.
        small_first = (
            f'<img src="data:image/png;base64,{base64.b64encode(small_imgs[0]).decode("ascii")}">'
            f'<img src="data:image/png;base64,{base64.b64encode(big_png).decode("ascii")}">'
        )
        picked_small = at._extract_html_data_images(small_first, max_images=4)
        self.assertEqual([item[1] for item in picked_small], [small_imgs[0], big_png])

    def test_inspect_attachments_surfaces_ocr_timeouts_and_message_budget_exceeded(self):
        png_bytes = b"\x89PNG\r\n\x1a\n" + (b"P" * 700)
        inline_png = b"\x89PNG\r\n\x1a\n" + (b"I" * 700)
        pdf_bytes = b"%PDF-1.4\n" + (b"0" * 700)
        msg = self._html_mail(
            f'<html><body><img src="data:image/png;base64,{base64.b64encode(inline_png).decode("ascii")}"></body></html>',
            extra_images=(png_bytes,),
        )
        msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename="scan.pdf")

        def fake_ext(kind: str, data: bytes):
            if kind == "png" and data == inline_png:
                return {"status": "timeout"}
            if kind == "png" and data == png_bytes:
                return {"status": "ok", "text": "", "qr_hosts": ["qr.example"], "ocr_used": False, "ocr_timed_out": True}
            return {"status": "ok", "text": "Part 1", "ocr_text": "OCR 1", "ocr_used": True, "ocr_timed_out": True}

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(channel, "extract_external", side_effect=fake_ext):
            _acc, coverage, qr_hosts, findings = at.inspect_attachments(msg)

        self.assertEqual(qr_hosts, ["qr.example"])
        self.assertEqual([c["status"] for c in coverage], ["timeout", "ocr_timeout", "ocr_timeout"])
        self.assertIs(findings["ocr_timed_out"], True)
        self.assertIs(findings["ocr_used"], True)
        self.assertEqual(findings["ocr_text_excerpt"], "OCR 1")

        # Per-message budget guard halts subsequent extractor calls and marks budget_exceeded.
        msg_budget = self._html_mail(
            f'<html><body><img src="data:image/png;base64,{base64.b64encode(inline_png).decode("ascii")}"></body></html>',
            extra_images=(png_bytes,),
        )
        msg_budget.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename="scan.pdf")
        # Exhaust the budget during the first request, independently of how
        # often the client checks its deadline before decoding or dispatch.
        def first_result(*args, **kwargs):
            clock.return_value = 140.0
            return {"status": "ok", "text": "", "ocr_used": False}

        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch.object(at.time, "monotonic", return_value=100.0) as clock, \
             patch.object(channel, "extract_external", side_effect=first_result) as m_ext:
            _acc2, cov2, _qr2, find2 = at.inspect_attachments(msg_budget)

        self.assertEqual(m_ext.call_count, 1)
        self.assertEqual([c["status"] for c in cov2], ["budget_exceeded", "budget_exceeded"])
        self.assertIs(find2["budget_exceeded"], True)


class ExtractorServerLockingTests(unittest.TestCase):
    def test_healthcheck_probe_does_not_block_behind_busy_work_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "ext.sock")
            stop_event = threading.Event()
            ready_event = threading.Event()
            work_entered = threading.Event()
            lock_state = {"active": 0, "max_active": 0}
            state_guard = threading.Lock()
            real_socket_cls = socket.socket

            class _StoppableServerSocket:
                def __init__(self, *args, **kwargs):
                    self._sock = real_socket_cls(*args, **kwargs)

                def __enter__(self):
                    self._sock.__enter__()
                    return self

                def __exit__(self, *exc):
                    return self._sock.__exit__(*exc)

                def bind(self, address):
                    return self._sock.bind(address)

                def listen(self, backlog=1):
                    res = self._sock.listen(backlog)
                    ready_event.set()
                    return res

                def accept(self):
                    while not stop_event.is_set():
                        readable, _, _ = select.select([self._sock], [], [], 0.05)
                        if readable:
                            return self._sock.accept()
                    raise OSError("server stopped")

                def __getattr__(self, name):
                    return getattr(self._sock, name)

            class _ServerSocketMod:
                AF_UNIX = socket.AF_UNIX
                SOCK_STREAM = socket.SOCK_STREAM
                SOL_SOCKET = socket.SOL_SOCKET
                SO_PEERCRED = socket.SO_PEERCRED
                socket = _StoppableServerSocket

            def fake_sandboxed(kind, data, *, timeout=None, diagnostics=None):
                if not data:
                    return {"status": "invalid"}
                if diagnostics is not None:
                    diagnostics.update(pages=[], qr_failed=False, links_failed=False)
                with state_guard:
                    lock_state["active"] += 1
                    lock_state["max_active"] = max(lock_state["max_active"], lock_state["active"])
                work_entered.set()
                try:
                    time.sleep(0.5)
                    return {"status": "ok", "text": f"{kind}:{len(data)}:{timeout is not None}"}
                finally:
                    with state_guard:
                        lock_state["active"] -= 1

            def run_srv():
                try:
                    server.serve()
                except OSError:
                    pass

            with patch.dict(os.environ, {"DOKIMASIA_EXTRACTOR_SOCKET": sock_path}), \
                 patch.object(server, "socket", _ServerSocketMod), \
                 patch.object(server.struct, "unpack", return_value=(0, 10001, 0)), \
                 patch.object(server, "extract_sandboxed", side_effect=fake_sandboxed):
                srv_thread = threading.Thread(target=run_srv, daemon=True)
                srv_thread.start()
                self.assertTrue(ready_event.wait(timeout=2.0))
                try:
                    res1_box: dict = {}
                    res2_box: dict = {}

                    def call_work1():
                        res1_box["res"] = channel.extract_external("png", b"payload-1")

                    def call_work2():
                        res2_box["res"] = channel.extract_external("png", b"payload-22", diagnostics=metrics)

                    metrics = {}
                    t1 = threading.Thread(target=call_work1, daemon=True)
                    t1.start()
                    self.assertTrue(work_entered.wait(timeout=2.0))

                    t2 = threading.Thread(target=call_work2, daemon=True)
                    t2.start()

                    probe_t0 = time.monotonic()
                    probe_res = channel.extract_external("pdf", b"")
                    probe_dt = time.monotonic() - probe_t0

                    self.assertEqual(probe_res, {"status": "invalid"})
                    self.assertLess(probe_dt, 0.35)

                    t1.join(timeout=3.0)
                    t2.join(timeout=3.0)
                    self.assertEqual(res1_box.get("res", {}).get("status"), "ok")
                    self.assertEqual(res2_box.get("res", {}).get("status"), "ok")
                    self.assertGreater(metrics['lock_wait_ms'], 0)
                    self.assertGreater(metrics['exec_ms'], 0)
                    self.assertGreaterEqual(metrics['total_ms'], metrics['lock_wait_ms'] + metrics['exec_ms'])
                    self.assertEqual(metrics['pages'], [])
                    self.assertEqual(lock_state["max_active"], 1)
                finally:
                    stop_event.set()
                    srv_thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
