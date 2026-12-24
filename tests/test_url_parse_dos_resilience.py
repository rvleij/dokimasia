"""Regression tests for URL/header DoS hardening, backoff, healthchecks, and poison-pill isolation."""
from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
import http.client
import io
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from dokimasia import (  # noqa: E402
    attachment_worker,
    card_server,
    catchup,
    classify,
    escalation,
    features,
    healthcheck,
    main,
    public_intel,
    rdap,
    runner,
    signals,
    web_verify,
)
from gap_fixtures import Box, config  # noqa: E402
from tests._fake_store import Store as FakeStore  # noqa: E402


REPORTED_MAIL = (
    b"Return-Path: <info@shop.example>\r\n"
    b'Authentication-Results: mail.example.com; dmarc=pass header.from="shop.example"; '
    b'dkim=pass header.d="shop.example"; spf=pass smtp.mailfrom="info@shop.example"\r\n'
    b"From: Example Shop <info@shop.example>\r\n"
    b"To: alex@example.com\r\n"
    b"Subject: Order list\r\n"
    b"Date: Tue, 10 Nov 2026 10:36:16 +0100\r\n"
    b"Message-ID: <test-92012228@shop.example>\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
    b"Hello,\r\n\r\n"
    b"you can download the order list from our website www.shop.example[https://www.shop.example]\r\n"
)


class _DummyStore:
    def __init__(self):
        self.marked: list[dict] = []
        self.alerts: list[tuple[str, str, dict]] = []
        self.last_uid_val = 0
        self._uv = 42

    def ingest_reputation(self, _path: str) -> bool:
        return False

    def uidvalidity(self, mailbox: str) -> int:
        return self._uv

    def set_uidvalidity(self, mailbox: str, value: int) -> None:
        self._uv = value

    def last_uid(self, mailbox: str) -> int:
        return self.last_uid_val

    def set_last_uid(self, mailbox: str, uid: int) -> None:
        if uid > self.last_uid_val:
            self.last_uid_val = uid

    def is_new(self, mailbox: str, uid: int, message_id: str | None) -> bool:
        return not any(r["uid"] == uid for r in self.marked)

    def mark_seen(self, mailbox: str, uid: int, message_id: str | None, *, status: str, **kw) -> None:
        self.marked.append({"mailbox": mailbox, "uid": uid, "message_id": message_id, "status": status, **kw})

    def add_alert(self, kind: str, text: str, **kw) -> None:
        self.alerts.append((kind, text, kw))

    def close(self) -> None:
        pass


class _DummyBox:
    def __init__(self, deleted: set[int] = frozenset()):
        self.deleted = set(deleted)

    def current_flags(self, uid: int) -> set[str]:
        return {"\\Deleted"} if uid in self.deleted else set()


class Layer1UrlAndHeaderHardeningTests(unittest.TestCase):
    def test_reported_bracketed_url_mail_and_full_process_uid(self):
        msg = features.parse_message(REPORTED_MAIL)
        links = features.extract_links(msg, 25, include_plain=True)
        self.assertEqual(links, [{"href": "https://www.shop.example", "anchor": ""}])
        body = features.body_analysis(msg, 6000)["text"]

        cb = features.extract_callback_signals(body, links, sender_domain="shop.example")
        self.assertFalse(cb["matched"])
        # Same-domain link does not count as an external link
        self.assertTrue(cb["zero_external_links"])
        cb_ext = features.extract_callback_signals(body, links, sender_domain="other.example")
        self.assertFalse(cb_ext["zero_external_links"])

        sig = signals.rule_signals(msg, authserv="mail.example.com", own_domain="example.com")
        self.assertEqual(sig["floor"], "safe")
        self.assertEqual(sig["auth"]["dmarc"], "pass")
        self.assertTrue(sig["auth"]["dkim_aligned"])
        self.assertFalse(escalation._has_external_payment_link(links, "shop.example", body=body))

        with tempfile.TemporaryDirectory() as d:
            cfg = dataclasses.replace(
                config("alex@example.com", mode="dark"),
                imap=dataclasses.replace(config("alex@example.com", mode="dark").imap, db_path=str(pathlib.Path(d) / "l.db")),
            )
            store = FakeStore(cfg.imap.db_path)
            store.mailbox = cfg.imap.mailbox
            store.set_uidvalidity(cfg.imap.mailbox, 1)
            box = Box(REPORTED_MAIL)
            fake_verdict = classify.Verdict(
                verdict="safe",
                confidence=0.95,
                category="order",
                reasons=["normal shop link"],
                asks_for={"payment": False, "credentials": False, "personal_data": False, "attachment_open": False},
                shape_requests_complete=True,
            )
            with mock.patch.object(classify, "api_key_from_env", return_value="dummy"), \
                 mock.patch.object(classify, "call", return_value=fake_verdict), \
                 mock.patch("dokimasia.virustotal.lookup", return_value=[]):
                action = main.process_uid(cfg, store, box, 10, dry_run=False, baseline=None)
            self.assertEqual(action, "none")

    def test_clean_and_extract_plain_urls_variants(self):
        cases = [
            ("www.shop.example[https://www.shop.example]", ["https://www.shop.example"]),
            ("[https://www.shop.example/]", ["https://www.shop.example/"]),
            ("[https://www.shop.example](https://evil.example)", ["https://www.shop.example", "https://evil.example"]),
            ("[https://a.example][https://b.example]", ["https://a.example", "https://b.example"]),
            ("(https://a.example)[https://b.example]", ["https://a.example", "https://b.example"]),
            ("`https://www.shop.example`", ["https://www.shop.example"]),
            ("https://www.shop.example&#93;", ["https://www.shop.example"]),
            ("https://www.shop.example&gt;", ["https://www.shop.example"]),
            ("(see https://en.wikipedia.org/wiki/Foo_(bar)).", ["https://en.wikipedia.org/wiki/Foo_(bar)"]),
            ("filter https://shop.example/search?filter[color]=red.", ["https://shop.example/search?filter[color]=red"]),
            ("[http://[::1]:8080/path]", ["http://[::1]:8080/path"]),
            ("[http://[::1]]", ["http://[::1]"]),
            ("https://www.shop.example\\]", ["https://www.shop.example"]),
            ("«https://www.shop.example»", ["https://www.shop.example"]),
            ('"https://www.shop.example",', ["https://www.shop.example"]),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(features.extract_plain_urls(text), expected)

    def test_malformed_nfkc_escaped_and_html_urls_never_crash_pipeline(self):
        adversarial_bodies = [
            ("text/plain", "Check https://[invalid/offer now"),
            ("text/plain", "Check https://[]/ now"),
            ("text/plain", "Check https://[a]b now"),
            ("text/plain", "Check https://shop.example\u2100/path"),
            ("text/plain", "Check https://shop.example\uff0f/path"),
            ("text/plain", "Check https://shop.example\uff1f/path"),
            ("text/plain", "Check https://shop.example\uff20/path"),
            ("text/plain", "Check https://shop.example\uff1a80/path"),
            ("text/plain", "Check https://shop.example:99999/pay"),
            ("text/plain", "Check https://shop.example:abc/pay"),
            ("text/plain", "Check https://\x00evil.example/"),
            ("text/plain", "Check https://www.shop.example]foo/bar"),
            ("text/plain", "Check https://tracker.example/?u=https%3A%2F%2Fdocs.google.com%5D"),
            ("text/plain", "Check https://shop.example&#93;"),
            ("text/html", '<a href="https://www.shop.example]">Order</a>'),
            ("text/html", '<a href="https://[bad">Order</a>'),
            ("text/html", '<a href="https://shop.example/">https://evil.example]</a>'),
            ("text/html", '<a href="https://shop.example\u2100">Click</a>'),
        ]
        for ctype, payload in adversarial_bodies:
            with self.subTest(ctype=ctype, payload=payload):
                raw = (
                    b"From: Sender <info@vendor.example>\r\n"
                    b"Subject: Test\r\n"
                    + f"Content-Type: {ctype}; charset=utf-8\r\n\r\n".encode("utf-8")
                    + payload.encode("utf-8")
                )
                msg = features.parse_message(raw)
                links = features.extract_links(msg, 25, include_plain=True)
                _ = features.link_hosts(msg)
                body = features.body_analysis(msg, 6000)["text"]
                _ = features.extract_callback_signals(body, links, sender_domain="vendor.example")
                sig = signals.rule_signals(
                    msg,
                    authserv="mail.example.com",
                    own_domain="example.com",
                    virustotal=[{"host": "evil.example", "status": "ok", "malicious": 6, "suspicious": 0, "total": 60}],
                )
                self.assertIn(sig["floor"], ("safe", "review", "suspicious", "phishing"))

    def test_abused_saas_and_unwrapped_url_hosts_strip_trailing_encoded_brackets(self):
        wrapped = [{"href": "https://tracker.example/r?u=https%3A%2F%2Fdocs.google.com%5D", "anchor": "Open"}]
        self.assertEqual(features.abused_saas_hosts(wrapped), ["docs.google.com"])
        self.assertIn("docs.google.com", signals.unwrapped_destinations(wrapped[0]["href"]))
        # Malformed wrapped hosts must not leak raw '[bad' fragments
        self.assertEqual(features._unwrapped_url_hosts("https://tracker.example/?u=https%3A%2F%2F%5Bbad"), ["tracker.example"])
        self.assertEqual(signals.unwrapped_destinations("https://tracker.example/?u=https%3A%2F%2F%5Bbad"), [])

    def test_fail_closed_security_invariants_preserved_on_malformed_urls(self):
        # Bracketed legitimate same-domain link works cleanly; malformed URLs fail closed
        self.assertFalse(
            escalation._has_external_payment_link([], "shop.example", body="Pay at [https://www.shop.example]")
        )
        for bad_href in ("https://[invalid/pay", "https://shop.example\u2100/pay", "https://www.shop.example]foo"):
            self.assertTrue(
                escalation._has_external_payment_link([], "shop.example", body=f"Pay at {bad_href}"),
                f"expected fail-closed True for {bad_href!r}",
            )

        v = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="newsletter",
            reasons=["promo"],
            asks_for={
                "paid_service": True,
                "payment": False,
                "credentials": False,
                "personal_data": False,
                "attachment_open": False,
                "third_party_referral": False,
                "off_channel": False,
            },
            shape_requests_complete=True,
        )
        sig = {
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "bulk": True,
            "hard": False,
            "hard_hits": [],
            "rspamd_caught": False,
            "floor": "safe",
            "history_hits": 5,
            "sent_to": 1,
            "facts": {"from_domain": "mail.patreon.com", "registrable_domain": "patreon.com", "freemail": False, "bulk": True},
        }
        rel = {"in_n": 5, "out_n": 1, "in_junk": 0}
        self.assertTrue(
            escalation.routine_newsletter_paid_service(
                signals=sig, verdict=v, payment={"changed": False, "accounts": [], "unknown_accounts": []},
                relation=rel, body="See [https://www.patreon.com/post]",
            )
        )
        for bad_body in ("See https://[invalid/offer", "See https://patreon.com\u2100/offer"):
            self.assertFalse(
                escalation.routine_newsletter_paid_service(
                    signals=sig, verdict=v, payment={"changed": False, "accounts": [], "unknown_accounts": []},
                    relation=rel, body=bad_body,
                )
            )

        # Linkless TOAD with broken fake URL stays zero_external_links=True (fail-closed)
        toad_body = (
            "Your Geek Squad antivirus protection plan has been auto-debited. "
            "Call support immediately at +1 800 555 0199 to cancel within 24 hours. "
            "Ref: https://[bad"
        )
        cb = features.extract_callback_signals(toad_body, [], sender_domain="random-sender.example")
        self.assertTrue(cb["matched"])
        self.assertTrue(cb["zero_external_links"])

    def test_rspamd_evidence_forged_dots_never_crash(self):
        msg = features.parse_message(
            b"From: a@shop.example\r\n"
            b"X-Spamd-Result: default: False [... / 15.00]; BAD_SYM(...) BAYES_HAM(-2.00)\r\n\r\nhi"
        )
        res = features.rspamd_evidence(msg)
        self.assertTrue(res["present"])
        self.assertIsNone(res["score"])
        self.assertEqual(res["symbols"], [{"name": "BAYES_HAM", "score": -2.0}])

    def test_adjacent_url_sites_guarded(self):
        # 1. public_intel.parse_openphish_hosts
        hosts = public_intel.parse_openphish_hosts("https://[bad\nhttps://shop.example\u2100\nhttps://phish.example/login\n")
        self.assertEqual(hosts, ["phish.example"])

        # 2. web_verify._normalize_search_results + _validate_canonical_url + search_web
        items = web_verify._normalize_search_results(
            "brave",
            {"web": {"results": [{"url": "https://[bad", "title": "Bad"}, {"url": "https://shop.example/ok", "title": "Ok"}]}},
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["domain"], "shop.example")
        ok, reason, *_ = web_verify._validate_canonical_url("https://shop.example\u2100/ok", "shop.example")
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid_url")
        sres = web_verify.search_web(None, "a@example.com", "shop", cfg={"provider": "searxng", "base_url": "https://[bad"})
        self.assertFalse(sres["ok"])
        self.assertEqual(sres["reason"], "missing_base_url")

        # 3. rdap redirect
        redir = rdap._SafeRdapRedirect()
        self.assertIsNone(redir.redirect_request(None, None, 302, "", {}, "https://[bad"))

        # 4. attachment_worker text + QR pixmap extractors (pure stdlib)
        att_hosts = attachment_worker._extract_http_hosts(
            "[https://evil.example] https://[bad https://shop.example\u2100"
        )
        self.assertEqual(att_hosts, ["evil.example"])

        fake_pix = mock.MagicMock(width=100, height=100, samples=b"\x00" * 10000)
        fake_codes = [
            mock.MagicMock(data=b"https://[bad"),
            mock.MagicMock(data="https://shop.example\u2100".encode("utf-8")),
            mock.MagicMock(data=b"https://qr.shop.example/pay]"),
        ]
        fake_pyzbar = mock.MagicMock(decode=mock.MagicMock(return_value=fake_codes))
        fake_pyzbar_pkg = mock.MagicMock(pyzbar=fake_pyzbar)
        with mock.patch.dict(sys.modules, {"pyzbar": fake_pyzbar_pkg, "pyzbar.pyzbar": fake_pyzbar}):
            qr_hosts = attachment_worker._qr_hosts_from_pixmap(fake_pix)
        self.assertEqual(qr_hosts, ["qr.shop.example"])

        # 5. card_server path + Referer guards
        srv = card_server.build_server(0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            c.request("GET", "/language?lang=en", headers={"Referer": "https://[bad"})
            resp = c.getresponse()
            resp.read()
            self.assertEqual(resp.status, 303)
            self.assertEqual(resp.getheader("Location"), "/")
            c.close()

            for method in (b"GET", b"HEAD", b"POST"):
                with socket.create_connection(("127.0.0.1", srv.server_port), timeout=5) as sock:
                    sock.sendall(
                        method + b" http://[bad HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    status_line = sock.recv(512).splitlines()[0]
                    self.assertTrue(
                        status_line.startswith((b"HTTP/1.0 400", b"HTTP/1.1 400")),
                        f"unexpected status line for {method!r}: {status_line!r}",
                    )
        finally:
            srv.shutdown()
            srv.server_close()


class Layer2BackoffAndHealthcheckTests(unittest.TestCase):
    def test_run_forever_backoff_does_not_reset_on_reconnect_and_records_health_errors(self):
        with tempfile.TemporaryDirectory() as d:
            health_path = pathlib.Path(d) / "mailbox.health"
            # Pre-seed corrupt health file to verify startup tolerates non-int consecutive_errors
            health_path.write_text('{"consecutive_errors": "bad", "last_poll": 0}', encoding="utf-8")
            cfg = dataclasses.replace(
                config("alex@example.com", mode="dark"),
                imap=dataclasses.replace(
                    config("alex@example.com", mode="dark").imap,
                    db_path=str(pathlib.Path(d) / "ledger.db"),
                    idle=False,
                    poll_seconds=1,
                ),
                db=dataclasses.replace(config("alex@example.com", mode="dark").db, health_path=str(health_path)),
            )
            sleeps: list[float] = []
            connect_calls = [0]
            cycle = [0]
            stop_cb: dict[object, object] = {}

            class _FlakyBox:
                def __init__(self):
                    self.is_alive = False

                def alive(self):
                    return self.is_alive

                def connect(self):
                    connect_calls[0] += 1
                    self.is_alive = True

                def ensure_folder(self, _folder):
                    pass

                def select(self, *_a, **_kw):
                    return 7

                def uids_since(self, _last):
                    cycle[0] += 1
                    if cycle[0] <= 3:
                        raise ValueError("secret-url-should-not-leak-in-health")
                    return []

                def close(self):
                    self.is_alive = False

            store = _DummyStore()

            def _install_sig(sig, fn):
                stop_cb[sig] = fn

            def _fake_sleep(sec):
                sleeps.append(sec)
                if cycle[0] == 3 and len(sleeps) == 3:
                    data = json.loads(health_path.read_text(encoding="utf-8"))
                    self.assertEqual(data["consecutive_errors"], 3)
                    self.assertEqual(data["last_error"], "ValueError")
                    self.assertNotIn("secret-url", json.dumps(data))
                if cycle[0] >= 4 or len(sleeps) >= 10:
                    stop_cb[main.signal.SIGTERM]()

            with mock.patch.object(main, "build_store", return_value=store), \
                 mock.patch.object(main, "build_baseline", return_value=None), \
                 mock.patch.object(main, "Mailbox", return_value=_FlakyBox()), \
                 mock.patch.object(main, "_apply_human_intents"), \
                 mock.patch.object(main.signal, "signal", side_effect=_install_sig), \
                 mock.patch.object(main.time, "sleep", side_effect=_fake_sleep):
                rc = main.run_forever(cfg)

            self.assertEqual(rc, 0)
            self.assertGreaterEqual(connect_calls[0], 4)
            # Exponential backoff across post-connect failures: 5, 10, 20 (never reset on reconnect!)
            self.assertEqual(sleeps[:3], [5, 10, 20])
            final_health = json.loads(health_path.read_text(encoding="utf-8"))
            self.assertEqual(final_health["consecutive_errors"], 0)
            self.assertEqual(final_health["last_error"], "")
            self.assertGreater(final_health["last_poll"], 0)

    def test_runner_and_in_container_healthchecks_detect_consecutive_errors_and_stale_polls(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            mb_toml = tmp / "alice.toml"
            mb_health = tmp / "alice.health"
            runner_health = tmp / "runner-health.json"
            mb_toml.write_text(
                f'[imap]\nidle = true\nidle_seconds = 1500\npoll_seconds = 10\n[db]\nhealth_path = "{mb_health}"\n',
                encoding="utf-8",
            )
            mb_health.write_text(
                json.dumps({"last_poll": 1000, "consecutive_errors": 0, "last_error": "", "last_error_at": 0}),
                encoding="utf-8",
            )
            runner_health.write_text(
                json.dumps({
                    "heartbeat": 2400.0,
                    "mailboxes": {
                        "alice": {
                            "running": True,
                            "pid": os.getpid(),
                            "started_at": 900.0,
                            "health_path": str(mb_health),
                            "max_poll_age": 1800.0,
                        }
                    },
                }),
                encoding="utf-8",
            )
            # Quiet 25-min IDLE (1400s < 1800s max_poll_age) stays healthy
            self.assertEqual(runner.healthcheck(runner_health, now=2400.0, check_pid=False), 0)

            # 3 consecutive cycle errors -> immediately unhealthy even within startup grace
            mb_health.write_text(
                json.dumps({"last_poll": 2390, "consecutive_errors": 3, "last_error": "ValueError", "last_error_at": 2395}),
                encoding="utf-8",
            )
            self.assertEqual(runner.healthcheck(runner_health, now=2400.0, check_pid=False), 1)

            # In-container healthcheck catches consecutive_errors >= 3 when DOKIMASIA_DAEMON_HEALTH_FILE points to it
            with mock.patch.dict(
                os.environ,
                {"DOKIMASIA_HEALTH_IN_CONTAINER": "1", "DOKIMASIA_DAEMON_HEALTH_FILE": str(mb_health)},
                clear=True,
            ):
                ok, line = healthcheck.check_dry_daemon()
                self.assertFalse(ok)
                self.assertIn("consecutive_errors=3 (ValueError)", line)

            # Stale poll past max_poll_age + startup grace -> unhealthy
            mb_health.write_text(
                json.dumps({"last_poll": 1000, "consecutive_errors": 0, "last_error": "", "last_error_at": 0}),
                encoding="utf-8",
            )
            runner_health.write_text(
                json.dumps({
                    "heartbeat": 3000.0,
                    "mailboxes": {
                        "alice": {
                            "running": True,
                            "pid": os.getpid(),
                            "started_at": 900.0,
                            "health_path": str(mb_health),
                            "max_poll_age": 1800.0,
                        }
                    },
                }),
                encoding="utf-8",
            )
            self.assertEqual(runner.healthcheck(runner_health, now=3000.0, check_pid=False), 1)


class Layer3PoisonPillCircuitBreakerTests(unittest.TestCase):
    def test_judge_backlog_isolates_deterministic_poison_pill_after_3_attempts_and_processes_next(self):
        cfg = config("alex@example.com", mode="dark")
        store = _DummyStore()
        box = _DummyBox()
        uid_errors: dict[tuple[int | None, int], tuple[str, int]] = {}
        processed_ok: list[int] = []

        def fake_process(_cfg, _store, _box, uid, **_kw):
            if uid == 10:
                raise ValueError("Invalid IPv6 URL https://secret.example]")
            processed_ok.append(uid)
            return "none"

        with mock.patch.object(main, "process_uid", side_effect=fake_process):
            for _attempt in range(2):
                with self.assertRaises(ValueError):
                    main._judge_backlog(
                        cfg, store, box, [10, 11], None,
                        dry_run=False, uid_errors=uid_errors, uv=5,
                    )
            self.assertEqual(store.last_uid("alex@example.com"), 0)
            self.assertEqual(processed_ok, [])

            # 3rd attempt isolates UID 10, advances last_uid, alerts without leaking raw URL, and handles UID 11!
            main._judge_backlog(
                cfg, store, box, [10, 11], None,
                dry_run=False, uid_errors=uid_errors, uv=5,
            )

        self.assertEqual(processed_ok, [11])
        self.assertEqual(store.last_uid("alex@example.com"), 11)
        self.assertEqual(len(store.marked), 1)
        self.assertEqual(store.marked[0]["uid"], 10)
        self.assertEqual(store.marked[0]["status"], "error")
        self.assertEqual(store.marked[0]["error"], "ValueError")
        self.assertEqual(len(store.alerts), 1)
        alert_kind, alert_text, _ = store.alerts[0]
        self.assertEqual(alert_kind, "review")
        self.assertIn("ValueError", alert_text)
        self.assertNotIn("secret.example", alert_text)

    def test_judge_backlog_never_skips_transient_errors(self):
        cfg = config("alex@example.com", mode="dark")
        store = _DummyStore()
        box = _DummyBox()
        uid_errors: dict[tuple[int | None, int], tuple[str, int]] = {}

        for exc in (OSError("imap reset"), classify.ClassifierError("503"), RuntimeError("db down")):
            with self.subTest(exc=type(exc).__name__), \
                 mock.patch.object(main, "process_uid", side_effect=exc):
                for _ in range(5):
                    with self.assertRaises(type(exc)):
                        main._judge_backlog(
                            cfg, store, box, [20, 21], None,
                            dry_run=False, uid_errors=uid_errors, uv=5,
                        )
        self.assertEqual(store.last_uid("alex@example.com"), 0)
        self.assertEqual(store.marked, [])
        self.assertEqual(store.alerts, [])

    def test_catchup_slice_isolates_deterministic_error_and_advances_cursor(self):
        from test_inbox_catchup import _FakeCatchupStore

        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        store = _FakeCatchupStore(mailbox="alice@example.com")
        store.db.rows["alice@example.com"] = {
            "mailbox": "alice@example.com",
            "uidvalidity": 9,
            "anchor_uid": 100,
            "phase": "initial_30d",
            "status": "running",
            "target_scope": "initial_30d",
            "target_min_uid": 1,
            "target_max_count": 10,
            "cursor_uid": 22,
            "batch_size": 10,
            "apply_actions": True,
            "suppress_push": True,
            "total_inbox_at_start": 2,
            "planned_n": 2,
            "processed_run_n": 0,
            "processed_total_n": 0,
            "skipped_total_n": 0,
            "remaining_older_n": 0,
            "oldest_remaining_at": None,
            "prompt_eligible": True,
            "pending_command": None,
            "pending_scope": None,
            "pending_batch_size": None,
            "pending_apply_actions": None,
            "last_error": None,
            "started_at": now,
            "completed_at": None,
        }
        cfg = config("alice@example.com", mode="dark")
        box = mock.MagicMock()
        box.uids_before.side_effect = lambda upper: [u for u in (20, 21) if u < upper]
        box.current_flags.return_value = set()

        uid_errors: dict[tuple[int, int], tuple[str, int]] = {}
        isolated: list[tuple[int, str, int, bool]] = []
        judged_ok: list[int] = []

        def judge(c_uid, *, apply_actions, suppress_push):
            if c_uid == 21:
                raise ValueError("Invalid IPv6 URL")
            judged_ok.append(c_uid)

        def isolate(c_uid, exc, *, attempts, suppress_push=False):
            isolated.append((c_uid, type(exc).__name__, attempts, suppress_push))

        for _ in range(2):
            with self.assertRaises(ValueError):
                catchup.run_catchup_slice(
                    store, cfg, box, uv=9, judge_uid_fn=judge,
                    uid_errors=uid_errors,
                    is_deterministic_fn=main._is_deterministic_uid_error,
                    isolate_uid_fn=isolate,
                )

        res = catchup.run_catchup_slice(
            store, cfg, box, uv=9, judge_uid_fn=judge,
            uid_errors=uid_errors,
            is_deterministic_fn=main._is_deterministic_uid_error,
            isolate_uid_fn=isolate,
        )
        self.assertEqual(isolated, [(21, "ValueError", 3, True)])
        self.assertEqual(judged_ok, [20])
        self.assertEqual(res["skipped"], 1)
        self.assertEqual(res["processed"], 1)
        self.assertEqual(res["status"], "complete")


if __name__ == "__main__":
    unittest.main()
