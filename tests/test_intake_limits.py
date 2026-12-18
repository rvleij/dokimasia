"""Portable, synthetic tests for Wave 1 intake budgets and coverage reporting."""

from contextlib import redirect_stdout
from email.message import EmailMessage
import io
import json
import os
import unittest
from unittest.mock import Mock, patch

from dokimasia import catchup, classify, features, i18n, imap_client, main, portal_pages
from tests._fake_store import Store
from tests.gap_fixtures import Box, NEW_IBAN, OLD_IBAN, SENDER, config, invoice
from tests.test_inbox_catchup import _FakeCatchupStore


def bulletin():
    msg = EmailMessage()
    msg["From"] = "Team <team@example.org>"
    msg["Message-ID"] = "<weekly@example.org>"
    msg["Subject"] = "Weekly schedule"
    msg.set_content("See https://example.org/news")
    msg.add_alternative('<p><a href="https://example.org/events">Events</a></p>', subtype="html")
    return msg


class ProcessingLimitsTests(unittest.TestCase):
    def test_partial_fetch_uses_one_peek_and_distinguishes_exact_limit(self):
        box = imap_client.Mailbox("imap.example.org", 993, "test", "example")
        box.conn = Mock()
        raw = bulletin().as_bytes()
        with patch.object(features, "MAX_MESSAGE_BYTES", len(raw)):
            box.conn.uid.return_value = ("OK", [(b"header", raw), b")"])
            self.assertEqual(box.fetch_raw(4), raw)
            box.conn.uid.assert_called_once_with("FETCH", "4", f"(BODY.PEEK[]<0.{len(raw) + 1}>)")
            self.assertEqual(features.parse_message(raw)["Subject"], "Weekly schedule")
            box.conn.uid.return_value = ("OK", [(b"header", raw + b"\n")])
            with self.assertRaises(features.InspectionLimit):
                box.fetch_raw(5)
            with self.assertRaises(features.InspectionLimit):
                features.parse_message(raw + b"\n")

    def test_mime_and_cpu_budgets_are_scoped_to_one_message(self):
        raw = bulletin().as_bytes()
        for field, cap in (("MAX_MIME_NODES", 2), ("MAX_MIME_DEPTH", 1)):
            with self.subTest(field=field), patch.object(features, field, cap):
                with self.assertRaises(features.InspectionLimit):
                    features.parse_message(raw)
                self.assertEqual(features.body_text(features.parse_message(b"\nHello")), "Hello")
        with patch.object(features.time, "thread_time", side_effect=[0, 100]):
            with self.assertRaises(features.InspectionLimit):
                features.parse_message(raw)
        self.assertEqual(len(list(features.parse_message(raw).walk())), 3)

    def test_alternate_parts_share_decoded_text_and_url_budgets(self):
        msg = bulletin()
        lengths = [len(part.get_content()) for part in msg.iter_parts()]
        with patch.object(features, "MAX_BODY_CHARS", max(lengths)):
            with self.assertRaises(features.InspectionLimit):
                features.body_analysis(msg)
        with patch.object(features, "MAX_URL_CANDIDATES", 1):
            with features.message_decoding():
                links = features.extract_links(msg, include_plain=True)
                self.assertEqual(len(links), 1)
                self.assertIn("url_count", features.message_soft_limits())
            with features.message_decoding():
                self.assertEqual(len(features.extract_links(msg, max_links=1, include_plain=True)), 1)
                self.assertEqual(features.message_soft_limits(), set())
            with features.message_decoding():
                urls = features.extract_plain_urls("https://example.org/news https://example.org/events")
                self.assertEqual(urls, ["https://example.org/news"])
                self.assertIn("url_count", features.message_soft_limits())

    def test_html_limit_bounds_both_readers_without_dropping_content(self):
        msg = bulletin()
        with patch.object(features, "MAX_HTML_DEPTH", 1):
            for reader in (features.body_analysis, features.detect_hidden_content):
                with self.subTest(reader=reader.__name__), features.message_decoding():
                    res = reader(msg)
                    self.assertIn("html_depth", features.message_soft_limits())
                    if reader is features.body_analysis:
                        self.assertIn("Events", res["html"])


class MailboxCoverageTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config(mode="dark")
        self.store = Store()
        self.addCleanup(self.store.close)
        self.store.mailbox = self.cfg.imap.mailbox
        self.store.set_uidvalidity(self.store.mailbox, 1)
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.dict(os.environ, DOKIMASIA_ATTACHMENT_EXTRACTION="0"))
        self.enterContext(patch.object(classify, "api_key_from_env", return_value="TEST"))
        self.model = self.enterContext(patch.object(
            classify, "call", return_value=classify.Verdict(verdict="safe", confidence=1.0)))
        self.second = self.enterContext(patch.object(classify, "second_opinion", return_value=None))

    def evidence(self, uid):
        row = self.store.db.execute("SELECT decision_evidence FROM mail WHERE uid=?", (uid,)).fetchone()
        return json.loads(row["decision_evidence"])

    def test_live_limit_isolated_once_and_next_message_processed(self):
        box = Box(b"")
        box.fetch_raw = Mock(side_effect=[bulletin().as_bytes(), b"From: friend@example.org\n\nHello"])
        errors = {}
        observer = Mock(mailbox=self.store.mailbox)
        with patch.object(features, "MAX_MIME_NODES", 1), \
                patch.object(main, "_profile_collector", side_effect=[observer, None]), \
                self.assertLogs("dokimasia", level="ERROR") as logged:
            main._judge_backlog(self.cfg, self.store, box, [3, 4], None, dry_run=False, uid_errors=errors, uv=1)
        observer.note.assert_called_once_with(observer.alias.return_value, "parse_error")
        self.assertNotIn("Weekly schedule", str(logged.output))
        row = self.store.db.execute("SELECT status,error FROM mail WHERE uid=3").fetchone()
        self.assertEqual(tuple(row), ("error", "InspectionLimit"))
        self.assertEqual(self.store.last_uid(self.store.mailbox), 4)
        self.assertNotIn("inspection_limit", self.evidence(4)["signal_codes"])
        self.assertEqual(self.store.incomplete_inspections, 1)
        self.assertEqual(errors, {})
        self.model.assert_called_once()
        main._judge_backlog(self.cfg, self.store, box, [3, 4], None, dry_run=False, uid_errors=errors, uv=1)
        self.assertEqual(box.fetch_raw.call_count, 2)
        self.assertEqual(len(self.store.pending_alerts()), 1)

    def test_invalid_model_keeps_payment_evidence_and_does_not_retry(self):
        self.store.verify_payment_anchor(SENDER, OLD_IBAN, verified_by="test", source_message_id="<test>")
        self.model.side_effect = classify.InvalidModelResponse("invalid provider output")
        box = Box(invoice(NEW_IBAN))
        main.process_uid(self.cfg, self.store, box, 5, dry_run=False)
        self.model.assert_called_once()
        self.second.assert_not_called()
        evidence = self.evidence(5)
        self.assertTrue(evidence["payment"]["changed"])
        self.assertNotEqual(evidence["floor"], "safe")
        self.assertIn("inspection_model", evidence["signal_codes"])
        self.assertIn("inspection_disabled", evidence["signal_codes"])
        self.assertNotIn("invalid provider output", json.dumps(evidence))
        self.assertEqual(self.store.incomplete_inspections, 1)
        self.assertFalse(any(c[0] in ("FLAG", "COPY", "GUARDED_EXPUNGE") for c in box.calls))

    def test_disabled_is_distinct_from_incomplete(self):
        main.process_uid(self.cfg, self.store, Box(invoice()), 1, dry_run=False)
        self.assertIn("inspection_disabled", self.evidence(1)["signal_codes"])
        self.assertEqual(getattr(self.store, "incomplete_inspections", 0), 0)

    def test_attachment_coverage_is_counted_once_per_message(self):
        gaps = [{"index": 1, "status": "timeout"}, {"index": 2, "status": "invalid_output"}]
        with patch("dokimasia.attachment_text.inspect_attachments", return_value=([], gaps, [], {})):
            main.process_uid(self.cfg, self.store, Box(invoice()), 1, dry_run=False)
        self.assertTrue({"inspection_limit", "inspection_attachment"} <= set(self.evidence(1)["signal_codes"]))
        self.assertEqual(self.store.incomplete_inspections, 1)

    def test_benign_attachment_states_do_not_mark_inspection_incomplete(self):
        benign_gaps = [
            {"index": 1, "status": "unsupported"},
            {"index": 2, "status": "no_text"},
            {"index": 3, "status": "external_resource"},
            {"index": 4, "status": "encrypted"},
            {"index": 5, "status": "active_content"},
            {"index": 6, "status": "image_count_limit"},
        ]
        with patch("dokimasia.attachment_text.inspect_attachments", return_value=([], benign_gaps, [], {})):
            main.process_uid(self.cfg, self.store, Box(invoice()), 1, dry_run=False)
        codes = set(self.evidence(1)["signal_codes"])
        self.assertFalse(codes & {"inspection_limit", "inspection_attachment"})
        self.assertEqual(getattr(self.store, "incomplete_inspections", 0), 0)

    def test_deep_html_runs_full_detection_and_records_inspection_limit(self):
        msg = bulletin()
        with patch.object(features, "MAX_HTML_DEPTH", 1):
            main.process_uid(self.cfg, self.store, Box(msg.as_bytes()), 1, dry_run=False)
        self.model.assert_called_once()
        codes = set(self.evidence(1)["signal_codes"])
        self.assertIn("inspection_limit", codes)
        self.assertEqual(self.store.incomplete_inspections, 1)


class CatchupAndDisplayTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config(mode="dark")
        self.store = _FakeCatchupStore(self.cfg.imap.mailbox)
        self.store.db.rows[self.store.mailbox] = {
            "uidvalidity": 1, "cursor_uid": 4, "status": "running", "target_min_uid": 1,
            "suppress_push": True, "apply_actions": False,
        }
        self.box = Mock()
        self.box.uids_before.side_effect = lambda cursor: list(range(1, cursor))
        self.box.current_flags.return_value = set()

    def test_catchup_limit_skips_once_without_delaying_other_mail(self):
        judge = Mock(side_effect=[features.InspectionLimit("size"), None, None])
        isolate = Mock()
        errors = {}
        result = catchup.run_catchup_slice(
            self.store, self.cfg, self.box, uv=1, judge_uid_fn=judge, uid_errors=errors,
            is_deterministic_fn=main._is_deterministic_uid_error, isolate_uid_fn=isolate)
        self.assertEqual(result, {"processed": 2, "skipped": 1, "status": "complete"})
        self.assertEqual([call.args[0] for call in judge.call_args_list], [3, 2, 1])
        isolate.assert_called_once()
        self.assertEqual(isolate.call_args.kwargs, {"attempts": 1, "suppress_push": True})
        self.assertEqual(errors, {})

    def test_catchup_yields_between_messages_and_resumes_without_duplicates(self):
        clock = Mock(return_value=0)
        judged = []

        def judge(uid, **kwargs):
            judged.append(uid)
            clock.return_value = 16

        with patch.object(catchup.time, "monotonic", clock):
            first = catchup.run_catchup_slice(self.store, self.cfg, self.box, uv=1, judge_uid_fn=judge)
            self.assertEqual(first, {"processed": 1, "skipped": 0, "status": "running"})
            self.assertEqual(self.store.db.rows[self.store.mailbox]["cursor_uid"], 3)
            second = catchup.run_catchup_slice(self.store, self.cfg, self.box, uv=1, judge_uid_fn=judge)
        self.assertEqual(second, {"processed": 2, "skipped": 0, "status": "complete"})
        self.assertEqual(judged, [3, 2, 1])

    def test_localized_inspection_in_summary_and_detail(self):
        for language, heading, model in (
            ("en", "Inspection coverage", "Model response invalid"),
            ("de", "Prüfumfang", "Ungültige Modellantwort"),
            ("nl", "Controlebereik", "Ongeldig modelantwoord"),
        ):
            with self.subTest(language=language), i18n.use_language(language):
                measured = {"signal_codes": ["inspection_model"]}
                self.assertIn((heading, model), portal_pages.measured_v2_rows(measured))
                self.assertIn(model, portal_pages._short_measured_line(measured))
                self.assertEqual(portal_pages.measured_v2_rows({"signal_codes": []}), [])


class SharedBudgetTests(unittest.TestCase):
    def test_forwarded_body_uses_outer_allowance(self):
        outer = EmailMessage()
        outer.set_content("first")
        inner = EmailMessage()
        inner.set_content("second")
        outer.add_attachment(inner)
        with patch.object(features, "MAX_BODY_CHARS", 8), self.assertRaises(features.InspectionLimit):
            features.body_analysis(outer)

    def test_history_budget_limits_actual_peek_and_never_uses_partial_data(self):
        from dokimasia import imap_context
        budget = imap_context.ContextBudget(remaining=10)
        box = imap_client.Mailbox("imap.example.org", 993, "test", "example")
        box.conn = Mock()
        box.conn.uid.return_value = ("OK", [(b"header", b"welcome")])
        self.assertEqual(imap_context._fetch_peek(box, 1, budget), b"welcome")
        self.assertIsNone(imap_context._fetch_peek(box, 2, budget))
        box.conn.uid.assert_called_with("FETCH", "2", "(BODY.PEEK[]<0.4>)")
        self.assertIsNone(imap_context._fetch_peek(box, 3, budget))
        self.assertEqual(box.conn.uid.call_count, 2)
        self.assertTrue(budget.limited)

    def test_decoded_text_is_bounded_and_cleared_on_failure(self):
        part = EmailMessage()
        part.set_content("first")
        with patch.object(part, "get_content", wraps=part.get_content) as read:
            with self.assertRaises(RuntimeError), features.message_decoding():
                self.assertEqual(features._decode_text_part(part), "first\n")
                self.assertEqual(features._decode_text_part(part), "first\n")
                self.assertEqual(read.call_count, 1)
                raise RuntimeError("end of job")
            part.set_content("next")
            with features.message_decoding(), patch.object(features, "MAX_CACHED_CHARS_PER_PART", 1):
                self.assertEqual(features._decode_text_part(part), "next\n")
                self.assertEqual(features._decode_text_part(part), "next\n")
                self.assertEqual(read.call_count, 3)

    def test_history_parse_limit_skips_one_message_and_keeps_others(self):
        from dokimasia import imap_context
        budget = imap_context.ContextBudget()
        box = Mock()
        box.conn = Mock()
        good = EmailMessage()
        good["From"] = "alice@example.org"
        good["Message-ID"] = "<good@example.org>"
        good["Subject"] = "Quarterly update"
        good.set_content("Hello")
        deep = bulletin()  # 3 MIME nodes
        raw_by_uid = {1: good.as_bytes(), 2: deep.as_bytes()}
        box.fetch_raw.side_effect = lambda uid: raw_by_uid[uid]
        with patch.object(imap_context, "resolve_context_folders", return_value=("INBOX",)), \
                patch.object(imap_context, "_select_readonly", return_value=True), \
                patch.object(imap_context, "_uid_search", return_value=[1, 2]), \
                patch.object(features, "MAX_MIME_NODES", 1):
            items = imap_context.fetch_sender_history(
                box, from_addr="alice@example.org", budget=budget,
            )
        self.assertTrue(budget.limited)
        self.assertEqual([i["uid"] for i in items], [1])

    def test_investigator_text_free_ocr_image_does_not_block_clearing(self):
        from dokimasia import investigator_worker
        p_text_free = investigator_worker.build_job_payload(
            facts={"from_addr": "a@example.org", "registrable_domain": "example.org"},
            auth={}, signals={}, verdict=classify.Verdict(verdict="review", confidence=0.5),
            decision=Mock(action="flag_only", level=1, colour="yellow", kind="review", reasons=[]),
            ocr_used=True, ocr_has_text=False,
        )
        self.assertTrue(p_text_free.get("ocr_used"))
        self.assertNotIn("ocr_has_text", p_text_free)

        p_with_text = investigator_worker.build_job_payload(
            facts={"from_addr": "a@example.org", "registrable_domain": "example.org"},
            auth={}, signals={}, verdict=classify.Verdict(verdict="review", confidence=0.5),
            decision=Mock(action="flag_only", level=1, colour="yellow", kind="review", reasons=[]),
            ocr_used=True, ocr_has_text=True,
        )
        self.assertTrue(p_with_text.get("ocr_has_text"))
