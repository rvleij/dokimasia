"""Unit tests for v2026.12.15 burst hardening:
- telemetry.py transient timeout isolation (no 30s thread-wide mute, terminal close retry)
- Stage-1 link-scan decoupling (LINK_SCAN_LIMIT vs [limits].max_links) + paired adversarial pivot
- Investigator prose-tolerant multi-call_tool JSON recovery (strictly refusing final mixing)
- imap_context.fetch_org_peer_history subdomain peer discovery
- scoped_ledger.vt_reserve stale request pruning
"""
from __future__ import annotations

from email.message import EmailMessage
import sqlite3
import types
import unittest
from unittest.mock import patch

import psycopg2

from dokimasia import (
    classify,
    features,
    imap_context,
    investigation_evidence,
    investigator,
    investigator_worker,
    signals,
    telemetry,
)
from dokimasia.scoped_ledger import ScopedLedger


def _newsletter_msg(n_links: int, *, extra_link_at: tuple[int, str, str] | None = None,
                    from_addr: str = "digest@ground.news", subject: str = "Daily News Digest") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"Ground News <{from_addr}>"
    msg["To"] = "reader@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = "<digest-1@ground.news>"
    msg["Authentication-Results"] = (
        "mx.example.org; dmarc=pass header.from=ground.news; dkim=pass header.d=ground.news; spf=pass"
    )
    items = []
    for i in range(n_links):
        if extra_link_at is not None and i == extra_link_at[0]:
            href, anchor = extra_link_at[1], extra_link_at[2]
        else:
            href, anchor = f"https://ground.news/article/{i}", f"Story {i}"
        items.append(f'<p><a href="{href}">{anchor}</a></p>')
    msg.set_content("Plain fallback digest")
    msg.add_alternative("<html><body>" + "\n".join(items) + "</body></html>", subtype="html")
    return msg


class TelemetryResilienceTests(unittest.TestCase):
    def setUp(self):
        for attr in ("conn", "source", "failed_source", "retry_after", "fail_streak"):
            if hasattr(telemetry._local, attr):
                delattr(telemetry._local, attr)

    def tearDown(self):
        for attr in ("conn", "source", "failed_source", "retry_after", "fail_streak"):
            if hasattr(telemetry._local, attr):
                delattr(telemetry._local, attr)

    def test_transient_query_canceled_does_not_mute_thread_and_retries_terminal_update(self):
        executed = []

        class _Cursor:
            def __init__(self, conn):
                self.conn = conn

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                executed.append(sql.strip().splitlines()[0])
                if self.conn.fail_next_insert and "INSERT INTO dokimasia.analysis_event" in sql:
                    self.conn.fail_next_insert = False
                    raise psycopg2.errors.QueryCanceled("canceling statement due to statement timeout")

            def fetchone(self):
                return (99,)

        class _FakeConn:
            closed = False
            fail_next_insert = True

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def cursor(self):
                return _Cursor(self)

            def close(self):
                self.closed = True

        fake_conn = _FakeConn()
        db_sentinel = object()
        run = telemetry._Run()
        run.db = db_sentinel
        run.identity = ("a@example.org", 1, 100)
        run.kind = "initial"
        run.trigger = "live"
        run.job_id = None
        run.attempt = 1
        run.card_link = None
        run.profile_action_id = None
        run.registered = True
        run.duration = 1234
        run.events = [{"stage": "fetch", "outcome": "ok", "offset_ms": 1, "duration_ms": 5, "metrics": {}}]

        with patch.object(telemetry, "_writer", return_value=fake_conn), patch.object(
            telemetry,
            "execute_values",
            side_effect=psycopg2.errors.QueryCanceled("canceling statement due to statement timeout"),
        ):
            telemetry._local.conn = fake_conn
            run.flush(final=True)

        # Must mark partial and run best-effort terminal UPDATE, WITHOUT muting the thread!
        self.assertTrue(run.partial)
        self.assertIsNone(getattr(telemetry._local, "failed_source", None))
        self.assertTrue(any("UPDATE dokimasia.analysis_run SET duration_ms=%s,outcome=%s,partial=true" in s for s in executed))

    def test_operational_error_uses_progressive_backoff_instead_of_immediate_30s(self):
        db_sentinel = object()
        run = telemetry._Run()
        run.db = db_sentinel
        run.identity = ("a@example.org", 1, 101)
        run.kind = "initial"
        run.trigger = "live"
        run.job_id = None
        run.attempt = 1
        run.card_link = None
        run.profile_action_id = None

        with patch.object(telemetry, "_writer", side_effect=psycopg2.OperationalError("conn refused")):
            with patch.object(telemetry.time, "monotonic", return_value=1000.0):
                run.flush(final=False)
                self.assertEqual(telemetry._local.fail_streak, 1)
                self.assertEqual(telemetry._local.retry_after, 1005.0)
            with patch.object(telemetry.time, "monotonic", return_value=1006.0):
                run.flush(final=False)
                self.assertEqual(telemetry._local.fail_streak, 2)
                self.assertEqual(telemetry._local.retry_after, 1021.0)


class LinkScanDecouplingTests(unittest.TestCase):
    def test_benign_60_link_newsletter_complete_and_full_link_summary(self):
        msg = _newsletter_msg(60)
        scan_limit = max(25, features.LINK_SCAN_LIMIT)
        all_links = features.extract_links(msg, scan_limit + 1, include_plain=True)
        links_truncated = len(all_links) > scan_limit
        all_links = all_links[:scan_limit]
        display_links = all_links[:25]

        self.assertFalse(links_truncated)
        self.assertEqual(len(all_links), 60)
        self.assertEqual(len(display_links), 25)

        sig = signals.rule_signals(msg, authserv="mx.example.org", max_links=scan_limit)
        self.assertFalse(sig["hard"])
        self.assertEqual(sig["floor"], "safe")

        facts = features.sender_facts(msg)
        prompt = classify.build_prompt(
            facts, sig["auth"], sig, "Daily digest", display_links, [], 4000,
            summary_links=all_links,
        )
        # Summary uses all_links beyond the 25-link display slice (up to summarize_link_roles's 50-link cap)
        # while [LINKS] stays capped at 25.
        self.assertIn("Link-overzicht: totaal=50", prompt)
        self.assertEqual(prompt.split("[LINKS]\n", 1)[1].split("\n[MAILTEKST", 1)[0].count("https://ground.news/article/"), 25)

        # Stage-2 payload for non-payment mail stays complete (no payment_links_clipped).
        verdict = classify.Verdict(verdict="safe", confidence=0.9, category="newsletter")
        decision = types.SimpleNamespace(level=1, action="flag_only", kind="review", colour="yellow", reasons=[])
        clean_pay = {
            "changed": False, "uncertain": False, "anchor_status": "missing",
            "accounts": [], "anchors": [], "unknown_accounts": [], "attachment_coverage": [],
        }
        snap = investigation_evidence.snapshot(
            signals=sig, verdict=verdict, payment=clean_pay, links=all_links, history=set(),
            incomplete=False, max_links=25,
        )
        payload = investigator_worker.build_job_payload(
            facts=facts, auth=sig["auth"], signals=sig, verdict=verdict, decision=decision,
            links=all_links, attachments=[], payment=clean_pay, evidence_snapshot=snap, max_links=25,
        )
        self.assertFalse(payload.get("inspection_incomplete", False), payload.get("inspection_incomplete_reasons"))
        self.assertEqual(len(payload["links"]), 25)

    def test_adversarial_60_link_pivot_at_position_45_caught_by_deterministic_sensors(self):
        # Paired adversarial pivots: malicious link hidden past max_links=25 at position #45.
        pivots = [
            ("punycode", "https://xn--pypal-4ve.example/login", "Verify", "punycode_link"),
            ("userinfo", "https://ground.news@evil.example/login", "Read more", "url_userinfo"),
            ("ip_host", "http://198.51.100.42/verify", "Read more", "url_ip_host"),
            ("mismatch", "https://evil-phish.example/steal", "https://ground.news/account", "link_text_mismatch"),
        ]
        scan_limit = max(25, features.LINK_SCAN_LIMIT)
        for name, href, anchor, expected_code in pivots:
            with self.subTest(pivot=name):
                msg = _newsletter_msg(60, extra_link_at=(45, href, anchor))
                sig = signals.rule_signals(msg, authserv="mx.example.org", max_links=scan_limit)
                self.assertIn(expected_code, sig["signal_codes"])

    def test_payment_mail_with_40_links_still_fails_closed_at_max_links_25(self):
        msg = _newsletter_msg(40, from_addr="billing@vendor.example", subject="Invoice #123")
        all_links = features.extract_links(msg, features.LINK_SCAN_LIMIT + 1, include_plain=True)
        facts = features.sender_facts(msg)
        sig = signals.rule_signals(msg, authserv="mx.example.org", max_links=features.LINK_SCAN_LIMIT)
        verdict = classify.Verdict(
            verdict="review", confidence=0.8, category="bill",
            payment_kind="routine_invoice", bill={"amount": "100.00"},
        )
        decision = types.SimpleNamespace(level=1, action="flag_only", kind="review", colour="yellow", reasons=[])
        snap = investigation_evidence.snapshot(
            signals=sig, verdict=verdict, payment={"changed": False, "uncertain": False,
            "anchor_status": "missing", "accounts": [], "anchors": [], "unknown_accounts": [],
            "attachment_coverage": []},
            links=all_links, history=set(), incomplete=False, max_links=25,
        )
        payload = investigator_worker.build_job_payload(
            facts=facts, auth=sig["auth"], signals=sig, verdict=verdict, decision=decision,
            links=all_links, attachments=[],
            payment={"changed": False, "uncertain": False, "anchor_status": "missing",
                     "accounts": [], "anchors": [], "unknown_accounts": [], "attachment_coverage": []},
            evidence_snapshot=snap, max_links=25,
        )
        self.assertTrue(payload.get("inspection_incomplete"))
        self.assertIn("payment_links_clipped", payload.get("inspection_incomplete_reasons", []))

    def test_extreme_501_link_mail_still_marks_links_truncated(self):
        msg = _newsletter_msg(501)
        scan_limit = max(25, features.LINK_SCAN_LIMIT)
        all_links = features.extract_links(msg, scan_limit + 1, include_plain=True)
        self.assertTrue(len(all_links) > scan_limit)

    def test_tail_link_past_display_cap_hits_openphish_blocks_routine_escalation_and_blocks_provider_collision(self):
        from dokimasia import escalation, main as main_mod, public_intel

        # Paired messages: 40-link benign newsletter vs. 40-link newsletter with an external shortener/phish link at #30.
        benign_msg = _newsletter_msg(40, from_addr="digest@ground.news", subject="Weekly Update")
        benign_msg["List-Unsubscribe"] = "<https://ground.news/unsubscribe>"
        pivot_msg = _newsletter_msg(
            40,
            from_addr="digest@ground.news",
            subject="Weekly Update",
            extra_link_at=(30, "https://pay-external.example/checkout", "Subscribe here"),
        )
        pivot_msg["List-Unsubscribe"] = "<https://ground.news/unsubscribe>"
        scan_limit = max(25, features.LINK_SCAN_LIMIT)
        all_benign = features.extract_links(benign_msg, scan_limit + 1, include_plain=True)[:scan_limit]
        all_pivot = features.extract_links(pivot_msg, scan_limit + 1, include_plain=True)[:scan_limit]
        display_pivot = all_pivot[:25]

        # 1. OpenPhish host check over deduplicated all_links catches tail host at #30 (missed if using display[:25]).
        class _FakeCur:
            def __init__(self):
                self._res = []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                if "to_regclass" in sql:
                    self._res = [(True,)]
                elif "public_feed_sync" in sql:
                    from datetime import datetime, timezone
                    now = datetime.now(timezone.utc)
                    self._res = [("openphish_host", "ok", 100, now, "ok")]
                else:
                    lookup = set(params[0]) if params else set()
                    self._res = [("openphish_host", "pay-external.example")] if "pay-external.example" in lookup else []

            def fetchone(self):
                return self._res[0]

            def fetchall(self):
                return list(self._res)

        fake_store = types.SimpleNamespace(
            dsn="postgresql://fake",
            db=types.SimpleNamespace(cursor=lambda: _FakeCur()),
        )
        hosts_full = list(dict.fromkeys(h for h in (features.safe_url_hostname(l["href"]) for l in all_pivot) if h))
        hosts_disp = list(dict.fromkeys(h for h in (features.safe_url_hostname(l["href"]) for l in display_pivot) if h))
        self.assertEqual(public_intel.check_local(fake_store, "ground.news", hosts_disp)["openphish_hosts"], [])
        self.assertEqual(
            [h["host"] for h in public_intel.check_local(fake_store, "ground.news", hosts_full)["openphish_hosts"]],
            ["pay-external.example"],
        )

        # 2. escalation.assess_contact(..., links=all_links) rejects routine_newsletter_paid_service on tail shortener.
        benign_facts = features.sender_facts(benign_msg)
        pivot_facts = features.sender_facts(pivot_msg)
        benign_sig = signals.rule_signals(benign_msg, authserv="mx.example.org", max_links=scan_limit)
        pivot_sig = signals.rule_signals(pivot_msg, authserv="mx.example.org", max_links=scan_limit)
        verdict = classify.Verdict(
            verdict="safe", confidence=0.95, category="newsletter",
            asks_for={"paid_service": True},
        )
        rel = {"in_n": 5, "out_n": 0, "in_junk": 0}
        dom_rel = {"dom": "ground.news", "in_n": 5, "in_junk": 0}
        clean_pay = {"accounts": [], "anchors": [], "unknown_accounts": [], "changed": False, "uncertain": False}
        body_txt = "Weekly digest with subscription offer"
        c_benign = escalation.assess_contact(
            signals=benign_sig, verdict=verdict, body=body_txt, links=all_benign,
            attachments=[], personal_score=0, facts=benign_facts, payment=clean_pay,
            relation=rel, domain_relation=dom_rel, brand_verified=True,
        )
        c_pivot_display_only = escalation.assess_contact(
            signals=pivot_sig, verdict=verdict, body=body_txt, links=display_pivot,
            attachments=[], personal_score=0, facts=pivot_facts, payment=clean_pay,
            relation=rel, domain_relation=dom_rel, brand_verified=True,
        )
        c_pivot_full = escalation.assess_contact(
            signals=pivot_sig, verdict=verdict, body=body_txt, links=all_pivot,
            attachments=[], personal_score=0, facts=pivot_facts, payment=clean_pay,
            relation=rel, domain_relation=dom_rel, brand_verified=True,
        )
        self.assertTrue(c_benign.get("routine_paid_service"))
        self.assertNotIn("paid_service", c_benign["intent"])
        self.assertTrue(c_pivot_display_only.get("routine_paid_service"))
        self.assertFalse(c_pivot_full.get("routine_paid_service"))
        self.assertIn("paid_service", c_pivot_full["intent"])

        # 3. _provider_collision_allowed stays strict whenever len(all_links) > len(display_links).
        provider_dom = next(p for p, _ in main_mod.fp_domains.PROVIDER_COLLISIONS)
        v_safe = classify.Verdict(
            verdict="safe", confidence=0.95, category="personal",
            sender_brand_fit="matches", provider_fields_complete=True,
        )
        body_info = {"plain": "hi", "html": "", "text": "hi"}
        self.assertTrue(main_mod._provider_collision_allowed(
            facts={"from_domain": provider_dom}, verdict=v_safe, payment=clean_pay,
            inspection=set(), body_info=body_info, body_limit=4000,
            links_truncated=False,
        ))
        self.assertFalse(main_mod._provider_collision_allowed(
            facts={"from_domain": provider_dom}, verdict=v_safe, payment=clean_pay,
            inspection=set(), body_info=body_info, body_limit=4000,
            links_truncated=(len(all_pivot) > len(display_pivot)),
        ))


class InvestigatorMultiCallToolRecoveryTests(unittest.TestCase):
    def test_recovers_first_call_tool_after_think_block_fenced_and_raw(self):
        fenced = (
            "<think>Need sender history and passive domain intel.</think>\n"
            "```json\n{\"action\": \"call_tool\", \"tool\": \"get_sender_history\", \"args\": {\"limit\": 3}}\n```\n"
            "```json\n{\"action\": \"call_tool\", \"tool\": \"get_passive_domain_intel\", \"args\": {\"domain\": \"example.org\"}}\n```"
        )
        parsed = investigator._parse_step_json(fenced)
        self.assertEqual(parsed["action"], "call_tool")
        self.assertEqual(parsed["tool"], "get_sender_history")

        raw_adjacent = (
            "<think>Check org peers and web entity.</think>\n"
            "{\"action\": \"call_tool\", \"tool\": \"get_org_peer_history\", \"args\": {}}\n"
            "{\"action\": \"call_tool\", \"tool\": \"query_web_entity\", \"args\": {\"query\": \"Telegraaf\"}}"
        )
        parsed_raw = investigator._parse_step_json(raw_adjacent)
        self.assertEqual(parsed_raw["tool"], "get_org_peer_history")

    def test_strictly_refuses_prose_between_fences_and_mixed_final(self):
        prose_between = (
            "<think>Step 1</think>\n"
            "```json\n{\"action\": \"call_tool\", \"tool\": \"get_sender_history\", \"args\": {}}\n```\n"
            "And next:\n"
            "```json\n{\"action\": \"call_tool\", \"tool\": \"get_passive_domain_intel\", \"args\": {\"domain\": \"example.org\"}}\n```"
        )
        mixed = (
            "<think>Done</think>\n"
            "{\"action\": \"call_tool\", \"tool\": \"get_sender_history\", \"args\": {}}\n"
            "{\"action\": \"final\", \"verdict\": \"safe\", \"confidence\": 0.99, \"summary\": \"ok\"}"
        )
        dup_final = (
            "{\"action\": \"final\", \"verdict\": \"phishing\", \"confidence\": 0.95, \"summary\": \"bad\"}\n"
            "{\"action\": \"final\", \"verdict\": \"safe\", \"confidence\": 0.99, \"summary\": \"ok\"}"
        )
        for payload in (prose_between, mixed, dup_final):
            with self.assertRaises(classify.ClassifierError):
                investigator._parse_step_json(payload)


class OrgPeerSubdomainSearchTests(unittest.TestCase):
    def _make_fake_imap_box(self, messages_by_uid: dict[int, bytes], *, support_or: bool = True):
        class _Conn:
            def __init__(self):
                self.searches = []

            def list(self):
                return "OK", [b'(\\HasNoChildren) "/" "INBOX"']

            def select(self, folder, readonly=True):
                return "OK", [b"1"]

            def uid(self, cmd, *args):
                if cmd == "SEARCH":
                    self.searches.append(args)
                    crit = args[1:]
                    if crit and crit[0] == "OR":
                        if not support_or:
                            return "BAD", [b"OR unsupported"]
                        needles = [str(crit[2]).strip('"').lower(), str(crit[4]).strip('"').lower()]
                    else:
                        needles = [str(crit[1]).strip('"').lower()]
                    matched = []
                    for u, raw in sorted(messages_by_uid.items()):
                        low = raw.decode("utf-8", errors="replace").lower()
                        if any(n in low for n in needles):
                            matched.append(str(u).encode())
                    return "OK", [b" ".join(matched)]
                if cmd == "FETCH":
                    u = int(args[0])
                    raw = messages_by_uid.get(u)
                    if not raw:
                        return "NO", []
                    return "OK", [(b"1 (BODY[] {10})", raw)]
                return "NO", []

        box = types.SimpleNamespace(
            conn=_Conn(),
            selected="INBOX",
            select=lambda folder, readonly=True: 1,
            fetch_raw=lambda uid: messages_by_uid[int(uid)],
        )
        return box

    def test_fetch_org_peer_history_finds_subdomain_peer_and_rejects_lookalike(self):
        msgs = {
            10: (
                b"From: Welkom <welkom@mail.telegraaf.nl>\r\n"
                b"To: reader@example.org\r\n"
                b"Subject: Welkom bij De Telegraaf\r\n"
                b"Message-ID: <welkom-1@mail.telegraaf.nl>\r\n"
                b"Date: Mon, 01 Dec 2026 09:00:00 +0100\r\n\r\nWelkom abonnee!\r\n"
            ),
            11: (
                b"From: Fake <billing@evil-telegraaf.nl>\r\n"
                b"To: reader@example.org\r\n"
                b"Subject: Fake\r\n"
                b"Message-ID: <fake-1@evil-telegraaf.nl>\r\n"
                b"Date: Tue, 02 Dec 2026 09:00:00 +0100\r\n\r\nFake!\r\n"
            ),
        }
        for support_or in (True, False):
            with self.subTest(support_or=support_or):
                box = self._make_fake_imap_box(msgs, support_or=support_or)
                items = imap_context.fetch_org_peer_history(
                    box,
                    registrable_domain="telegraaf.nl",
                    exclude_addr="factuur@telegraaf.nl",
                    own_mailbox="reader@example.org",
                    folders=("INBOX",),
                )
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["from_addr"], "welkom@mail.telegraaf.nl")
                if support_or:
                    self.assertEqual(len(box.conn.searches), 1)
                else:
                    self.assertEqual(len(box.conn.searches), 3)

    def test_fetch_org_peer_history_cold_domain_does_not_repeat_searches_when_or_succeeds_empty(self):
        box = self._make_fake_imap_box({}, support_or=True)
        items = imap_context.fetch_org_peer_history(
            box,
            registrable_domain="cold-org.example",
            exclude_addr="info@cold-org.example",
            own_mailbox="reader@example.org",
            folders=("INBOX",),
        )
        self.assertEqual(items, [])
        # OR succeeded with 0 matches: must NOT fall back to 2 extra searches.
        self.assertEqual(len(box.conn.searches), 1)


class VtRequestPruningTests(unittest.TestCase):
    def test_vt_reserve_prunes_stale_requests_older_than_2h(self):
        class _SqliteLedger(ScopedLedger):
            def __init__(self):
                self.mailbox = "a@example.org"
                self.conn = sqlite3.connect(":memory:")
                self.conn.row_factory = sqlite3.Row
                self.conn.executescript(
                    """
                    CREATE TABLE vt_quota_state (id INTEGER PRIMARY KEY, disabled_until REAL NOT NULL, reason TEXT);
                    INSERT INTO vt_quota_state(id, disabled_until, reason) VALUES (1, 0, '');
                    CREATE TABLE vt_requests (token TEXT PRIMARY KEY, requested_at REAL NOT NULL);
                    CREATE TABLE vt_counts (bucket TEXT PRIMARY KEY, n INTEGER NOT NULL);
                    CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                    """
                )

            def _rows(self, sql, params=()):
                return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

            def _write(self, sql, params=()):
                self.conn.execute(sql, params)

        ledger = _SqliteLedger()
        now = 1_700_010_000.0
        ledger.conn.execute("INSERT INTO vt_requests(token, requested_at) VALUES ('old', ?)", (now - 8000,))
        ledger.conn.execute("INSERT INTO vt_requests(token, requested_at) VALUES ('recent', ?)", (now - 30,))
        ledger.conn.commit()

        status = ledger.vt_reserve(now=now)
        self.assertEqual(status, "ok")
        tokens = {r["token"] for r in ledger._rows("SELECT token FROM vt_requests")}
        self.assertNotIn("old", tokens)
        self.assertIn("recent", tokens)
        self.assertEqual(len(tokens), 2)
