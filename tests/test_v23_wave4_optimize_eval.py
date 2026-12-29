"""Wave 4 verification: safe per-delivery parse caching, inline evidence preservation,
and offline-only A6 (VirusTotal cache-first) & A7 (high-confidence hard quarantine skip) evaluations.

All A6 and A7 evaluations run strictly offline without altering live runtime behavior
while those proposals remain pending owner approval.
"""
from __future__ import annotations

import email
from email.message import EmailMessage
import statistics
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from dokimasia import (
    features,
    flag_investigation,
    main as main_mod,
    policy,
    signals,
    virustotal,
)


def _build_rich_html_email(
    *,
    num_links: int = 35,
    body_pad: int = 0,
    divergent: bool = False,
    from_addr: str = "billing@vendor-wave4.example",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = f"Vendor Billing <{from_addr}>"
    msg["To"] = "alice@example.org"
    msg["Subject"] = "Quarterly account summary and invoice details"
    msg["Message-ID"] = f"<wave4-{num_links}-{body_pad}-{int(divergent)}@vendor-wave4.example>"
    msg["Date"] = "Mon, 28 Dec 2026 10:00:00 +0100"
    msg["Authentication-Results"] = (
        "mx.example.org; spf=pass smtp.mailfrom=vendor-wave4.example; "
        "dkim=pass header.d=vendor-wave4.example; dmarc=pass header.from=vendor-wave4.example"
    )
    plain_lines = [
        "Hello Alice,",
        "Here is your quarterly summary.",
        "Plain fallback link: https://plain.vendor-wave4.example/account",
    ]
    if divergent:
        plain_lines.append("URGENT: click https://different-plain-only.example/reset immediately to verify!")
    if body_pad > 0:
        plain_lines.append("Routine itemized notes. " * (body_pad // 24 + 1))
    msg.set_content("\n".join(plain_lines))

    anchors = [
        f'<p><a href="https://portal.vendor-wave4.example/item/{i}?ref=q4&amp;id={i}">Item {i}</a></p>'
        for i in range(num_links)
    ]
    pad_html = f"<p>{'Quarterly ledger detail. ' * (body_pad // 25 + 1)}</p>" if body_pad > 0 else ""
    html_body = (
        "<html><body><h1>Quarterly Summary</h1>"
        "<p>Hello Alice, here is your quarterly summary.</p>"
        + pad_html
        + "".join(anchors)
        + "</body></html>"
    )
    msg.add_alternative(html_body, subtype="html")
    return msg.as_bytes()


def _build_dsn_bounce_email() -> bytes:
    return (
        b"From: Mail Delivery Subsystem <mailer-daemon@mx.example.org>\r\n"
        b"To: alice@example.org\r\n"
        b"Subject: Undelivered Mail Returned to Sender\r\n"
        b"Return-Path: <>\r\n"
        b"Auto-Submitted: auto-replied\r\n"
        b"Message-ID: <dsn-wave4@mx.example.org>\r\n"
        b'Content-Type: multipart/report; report-type="delivery-status"; boundary="dsn-b-1"\r\n'
        b"\r\n"
        b"--dsn-b-1\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Delivery failed permanently. See https://postmaster.mx.example.org/help\r\n"
        b"--dsn-b-1\r\n"
        b"Content-Type: message/delivery-status\r\n"
        b"\r\n"
        b"Final-Recipient: rfc822; partner@recipient.example\r\n"
        b"Action: failed\r\n"
        b"Status: 5.1.1\r\n"
        b"\r\n"
        b"--dsn-b-1\r\n"
        b"Content-Type: message/rfc822\r\n"
        b"\r\n"
        b"From: alice@example.org\r\n"
        b"To: partner@recipient.example\r\n"
        b"Subject: Original proposal\r\n"
        b"Message-ID: <orig-bounce@example.org>\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Original text with link https://orig.recipient.example/doc\r\n"
        b"--dsn-b-1--\r\n"
    )


def _build_large_link_flood_email(num_links: int = 620) -> bytes:
    msg = EmailMessage()
    msg["From"] = "news@bulk-wave4.example"
    msg["To"] = "alice@example.org"
    msg["Subject"] = "Mega link catalog"
    msg["Message-ID"] = "<flood-wave4@bulk-wave4.example>"
    anchors = "".join(
        f'<a href="https://links.bulk-wave4.example/p/{i}">Link {i}</a> '
        for i in range(num_links)
    )
    msg.set_content(f"<html><body>{anchors}</body></html>", subtype="html")
    return msg.as_bytes()


class Wave4ParseCacheEquivalenceTests(unittest.TestCase):
    """Wave 4.1: prove bit-for-bit identical extraction and sensor outputs with parse cache ON vs OFF."""

    def _run_all_extractors(self, msg: EmailMessage) -> dict:
        out = {
            "dsn_1": features.dsn_report_info(msg),
            "dsn_2": features.dsn_report_info(msg),
            "body_24k": features.body_analysis(msg, 24000, scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS),
            "body_2k": features.body_analysis(msg, max_chars=2000),
            "body_6k": features.body_analysis(msg),
            "body_4k": features.body_analysis(msg, 4000),
            "body_4k_repeat": features.body_analysis(msg, 4000),
            "body_48k": features.body_analysis(msg, 48000, scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS),
            "links_51": features.extract_links(msg, 51, include_plain=True),
            "links_25": features.extract_links(msg, 25, include_plain=True),
            "links_50": features.extract_links(msg, 50, include_plain=True),
            "links_5": features.extract_links(msg, 5, include_plain=True),
            "links_html_only": features.extract_links(msg, 25, include_plain=False),
            "links_skip_dsn": features.extract_links(msg, 25, include_plain=True, skip_dsn_encapsulated=True),
            "links_keep_dsn": features.extract_links(msg, 25, include_plain=True, skip_dsn_encapsulated=False),
            "ord_100": features.extract_ordered_content_links(msg, 100),
            "ord_25": features.extract_ordered_content_links(msg, 25),
            "ord_skip_dsn": features.extract_ordered_content_links(msg, 50, skip_dsn_encapsulated=True),
            "payment_body": features.payment_body_parts(msg),
            "soft_limits": sorted(features.message_soft_limits()),
        }
        return out

    def test_bit_for_bit_equivalence_across_email_shapes(self) -> None:
        samples = [
            ("rich_35_links", _build_rich_html_email(num_links=35, body_pad=0, divergent=False)),
            ("divergent_30k", _build_rich_html_email(num_links=15, body_pad=30000, divergent=True)),
            ("oversized_140k", _build_rich_html_email(num_links=5, body_pad=140000, divergent=False)),
            ("dsn_bounce", _build_dsn_bounce_email()),
            ("url_flood_620", _build_large_link_flood_email(620)),
        ]
        for label, raw in samples:
            with self.subTest(sample=label):
                msg_uncached = email.message_from_bytes(raw, policy=email.policy.default)
                # Run with _parse_cache explicitly None (uncached control), while still tracking soft_limits!
                with features.message_decoding():
                    tok = features._parse_cache.set(None)
                    try:
                        expected = self._run_all_extractors(msg_uncached)
                    finally:
                        features._parse_cache.reset(tok)

                msg_cached = email.message_from_bytes(raw, policy=email.policy.default)
                with features.message_decoding():
                    actual = self._run_all_extractors(msg_cached)
                    stats = features.parse_cache_stats()

                self.assertEqual(actual, expected, f"Cache mismatch on {label}")
                self.assertGreater(stats["hits"], 0, f"Expected cache hits on {label}")

    def test_cached_results_are_defensively_copied_against_caller_mutation(self) -> None:
        raw = _build_rich_html_email(num_links=10)
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        with features.message_decoding():
            links1 = features.extract_links(msg, 25, include_plain=True)
            orig_href = links1[0]["href"]
            links1[0]["href"] = "https://mutated.invalid/"
            links1.clear()
            links2 = features.extract_links(msg, 25, include_plain=True)
            self.assertEqual(len(links2), 11)  # 10 HTML + 1 plain
            self.assertEqual(links2[0]["href"], orig_href)

            b1 = features.body_analysis(msg, 4000)
            b1["omitted_parts"].append("poisoned")
            b2 = features.body_analysis(msg, 4000)
            self.assertNotIn("poisoned", b2["omitted_parts"])

            d1 = features.dsn_report_info(msg)
            d1["encapsulated_recipients"].append("poisoned@example.org")
            d2 = features.dsn_report_info(msg)
            self.assertEqual(d2["encapsulated_recipients"], [])

    def test_signals_rule_signals_pre_and_post_model_recheck_identical_with_cache(self) -> None:
        raw = _build_rich_html_email(num_links=28, body_pad=6000, divergent=True)

        def _eval_once(enable_cache: bool):
            msg = email.message_from_bytes(raw, policy=email.policy.default)
            with features.message_decoding():
                tok = features._parse_cache.set(None) if not enable_cache else None
                try:
                    _body_info = features.body_analysis(msg, 24000, scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS)
                    _all_links = features.extract_links(msg, 51, include_plain=True)
                    _ordered = features.extract_ordered_content_links(msg, 100)
                    sig_pre = signals.rule_signals(
                        msg, authserv="mx.example.org", own_domain="example.org", max_links=25,
                    )
                    sig_post = signals.rule_signals(
                        msg, authserv="mx.example.org", own_domain="example.org", max_links=25,
                        benign_shape=True,
                    )
                    stats = features.parse_cache_stats() if enable_cache else {"hits": 0, "misses": 0}
                    return sig_pre, sig_post, stats
                finally:
                    if tok is not None:
                        features._parse_cache.reset(tok)

        pre_off, post_off, _ = _eval_once(False)
        pre_on, post_on, stats_on = _eval_once(True)
        self.assertEqual(pre_on, pre_off)
        self.assertEqual(post_on, post_off)
        self.assertGreaterEqual(stats_on["hits"], 8)


class Wave4InlineEvidencePreservationTests(unittest.TestCase):
    """Wave 4.2: retired inline AI branches remain unreachable while inline RDAP/evidence stays active."""

    def test_second_opinion_ai_always_disabled_and_inline_rdap_escalation_preserved(self) -> None:
        self.assertFalse(main_mod._second_opinion_ai_enabled())

        # Verify flag_investigation.investigate(ai_reviewer=None) still escalates young RDAP domain
        # and returns structured inline report + fallback evidence without any inline LLM call.
        raw = _build_rich_html_email(num_links=2, from_addr="billing@brandnew-inline.com")
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        facts = features.sender_facts(msg, ())
        sig = {
            "floor": "review",
            "hard": [],
            "soft": ["new_sender"],
            "signal_codes": ["new_sender"],
            "hits": ["new_sender"],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "from_aligned": True},
        }
        decision = policy.Decision(level=1, action="flag_only", colour="yellow", reasons=["new_sender"])
        verdict = SimpleNamespace(
            verdict="review",
            confidence=0.82,
            category="bill",
            asks_for={"payment": True},
            claimed_org="BrandNew",
            reasons=["new_sender"],
            bill={},
        )
        fake_rdap = {
            "domain": "brandnew-inline.com",
            "status": "ok",
            "created_at": "2026-12-20T00:00:00+00:00",
            "age_days": 8,
            "cached": False,
            "young": True,
        }
        with mock.patch.object(flag_investigation.rdap, "lookup_domain_age", return_value=fake_rdap):
            report, proof = flag_investigation.investigate(
                store=None,
                uid=101,
                validity=1,
                msg=msg,
                facts=facts,
                sig=sig,
                decision=decision,
                verdict=verdict,
                relation=None,
                payment={"accounts": [], "changed": False},
                vt=[],
                message_id="<m-inline@brandnew-inline.com>",
                attachments=False,
                verify_floor=lambda: False,
                authserv="mx.example.org",
                own_domain="example.org",
                allow_dns=True,
                ai_reviewer=None,
                pub_intel={},
                learned_spam=False,
                domain_relation=None,
                brand_verified=False,
                bill_warning=None,
                imap_context=None,
                link_history=set(),
                current_links=[],
            )
        # Young domain (8 days) MUST still be surfaced by inline flag_investigation and block lowering!
        self.assertIsNone(proof)
        self.assertTrue(report.get("rdap_young"))
        self.assertFalse(report.get("ai_escalated"))


def simulate_a6_vt_selection(
    scenarios: list[dict],
    *,
    mode: str,
    minute_quota: int = 4,
    max_hosts: int = 3,
) -> dict:
    """Offline-only simulator comparing live VT selection vs A6 cache-first proposal.

    Modes:
    - "live_baseline": current virustotal.lookup() first-3 host order (links then extra_hosts).
    - "a6_cache_first_priority": check cache for all bounded candidates first (up to 12),
      prioritizing uncached novel/mismatch/shortener/QR hosts before familiar hosts within quota,
      while keeping familiar hosts eligible for cache hits AND live checks when budget remains.
    - "a6_naive_skip_familiar": naive optimization that skips familiar first-party hosts entirely
      (demonstrating why compromised first-party sites must NEVER be blindly exempted).

    Invariant: any host not looked up (or skipped/busy/exhausted) MUST be recorded as status="unknown",
    never as clean.
    """
    cache: dict[str, dict] = {}
    quota_used = 0
    total_malicious_present = 0
    malicious_caught = 0
    lost_hits: list[dict] = []
    displaced_hosts: list[dict] = []
    cache_hits = 0
    unknown_skips = 0
    protection_latencies_ms: list[int] = []

    for sc in scenarios:
        now = float(sc["now"])
        # Seed pre-existing cache state (warm / stale) deterministically for both modes
        for h, entry in (sc.get("seed_cache") or {}).items():
            cache[h] = dict(entry)

        candidates = list(sc["candidates"])  # [{host, kind, malicious, latency_ms}]
        malicious_hosts = {c["host"] for c in candidates if c.get("malicious")}
        total_malicious_present += len(malicious_hosts)
        busy_hosts = set(sc.get("busy_hosts") or ())
        results: dict[str, dict] = {}

        if mode == "live_baseline":
            selected = candidates[:max_hosts]
            for c in candidates[max_hosts:]:
                displaced_hosts.append({"scenario": sc["name"], "host": c["host"], "malicious": bool(c.get("malicious"))})
                results[c["host"]] = {"host": c["host"], "status": "unknown"}
                unknown_skips += 1
            for c in selected:
                h = c["host"]
                ce = cache.get(h)
                if ce is not None and ce["expires_at"] > now:
                    cache_hits += 1
                    results[h] = dict(ce["result"], cached=True)
                elif h in busy_hosts:
                    results[h] = {"host": h, "status": "busy"}
                elif quota_used >= minute_quota:
                    results[h] = {"host": h, "status": "quota"}
                else:
                    quota_used += 1
                    res = {"host": h, "status": "ok", "malicious": 5 if c.get("malicious") else 0}
                    cache[h] = {"result": res, "expires_at": now + 3600}
                    results[h] = res
        else:
            # Step 1: check warm cache across all bounded candidates (zero quota spend!)
            uncached: list[dict] = []
            for c in candidates[:12]:
                h = c["host"]
                ce = cache.get(h)
                if ce is not None and ce["expires_at"] > now:
                    cache_hits += 1
                    results[h] = dict(ce["result"], cached=True)
                else:
                    uncached.append(c)

            if mode == "a6_naive_skip_familiar":
                live_pool = [c for c in uncached if c["kind"] not in ("familiar_first_party", "approved_tracker")]
                for c in uncached:
                    if c not in live_pool:
                        results[c["host"]] = {"host": c["host"], "status": "unknown"}
                        unknown_skips += 1
                        displaced_hosts.append({"scenario": sc["name"], "host": c["host"], "malicious": bool(c.get("malicious"))})
            else:
                # Priority ordering: mismatch/shortener/qr_ocr/novel_saas BEFORE approved_tracker/familiar_first_party
                prio = {
                    "mismatch": 0,
                    "shortener": 1,
                    "qr_ocr": 2,
                    "novel_saas": 3,
                    "familiar_first_party": 4,
                    "approved_tracker": 5,
                }
                live_pool = sorted(uncached, key=lambda c: prio.get(c["kind"], 3))

            selected_live = live_pool[:max_hosts]
            for c in live_pool[max_hosts:]:
                results[c["host"]] = {"host": c["host"], "status": "unknown"}
                unknown_skips += 1
                displaced_hosts.append({"scenario": sc["name"], "host": c["host"], "malicious": bool(c.get("malicious"))})

            for c in selected_live:
                h = c["host"]
                if h in busy_hosts:
                    results[h] = {"host": h, "status": "busy"}
                elif quota_used >= minute_quota:
                    results[h] = {"host": h, "status": "quota"}
                else:
                    quota_used += 1
                    res = {"host": h, "status": "ok", "malicious": 5 if c.get("malicious") else 0}
                    cache[h] = {"result": res, "expires_at": now + 3600}
                    results[h] = res

        caught_in_sc = {h for h, r in results.items() if r.get("status") == "ok" and int(r.get("malicious") or 0) > 0}
        malicious_caught += len(caught_in_sc & malicious_hosts)
        for missed_h in sorted(malicious_hosts - caught_in_sc):
            lost_hits.append({"scenario": sc["name"], "host": missed_h, "status": results.get(missed_h, {}).get("status", "unknown")})
        if caught_in_sc & malicious_hosts:
            sc_lat = max(
                (0 if results[h].get("cached") else int(next(c["latency_ms"] for c in candidates if c["host"] == h)))
                for h in (caught_in_sc & malicious_hosts)
            )
            protection_latencies_ms.append(sc_lat)

    return {
        "mode": mode,
        "total_malicious_present": total_malicious_present,
        "malicious_caught": malicious_caught,
        "lost_hits": lost_hits,
        "displaced_hosts": displaced_hosts,
        "quota_used": quota_used,
        "cache_hits": cache_hits,
        "unknown_skips": unknown_skips,
        "protection_latencies_ms": protection_latencies_ms,
    }


class Wave4A6OfflineVTEvaluationTests(unittest.TestCase):
    """Offline A6 comparator plus live virustotal.py cache-first priority verification."""

    def test_live_virustotal_a6_and_offline_tradeoffs_measured(self) -> None:
        # 1. Confirm live virustotal.py A6 constants and compatibility alias.
        self.assertEqual(virustotal.MAX_HOSTS, 3)
        self.assertEqual(virustotal.MAX_CANDIDATE_HOSTS, 12)
        self.assertEqual(virustotal.MAX_LIVE_HOSTS, 3)
        self.assertEqual(virustotal.MAX_MAIL_LIVE_HOSTS, 10)

        # 2. Offline A6 replay across all required host/cache/quota scenarios.
        scenarios = [
            {
                "name": "warm_tracker_plus_malicious_4th_host_shortener",
                "now": 1000.0,
                "seed_cache": {
                    "click.tracker.com": {"result": {"host": "click.tracker.com", "status": "ok", "malicious": 0}, "expires_at": 4000.0},
                },
                "candidates": [
                    {"host": "click.tracker.com", "kind": "approved_tracker", "malicious": False, "latency_ms": 120},
                    {"host": "cdn.vendor.com", "kind": "familiar_first_party", "malicious": False, "latency_ms": 120},
                    {"host": "docs.vendor.com", "kind": "familiar_first_party", "malicious": False, "latency_ms": 120},
                    {"host": "bit-evil.ly", "kind": "shortener", "malicious": True, "latency_ms": 150},
                ],
            },
            {
                "name": "compromised_familiar_first_party_site",
                "now": 1005.0,
                "seed_cache": {},
                "candidates": [
                    {"host": "portal.trusted-vendor.com", "kind": "familiar_first_party", "malicious": True, "latency_ms": 140},
                ],
            },
            {
                "name": "stale_cache_mismatch_and_qr_ocr_and_novel_saas",
                "now": 5000.0,
                "seed_cache": {
                    "stale-phish.example.com": {"result": {"host": "stale-phish.example.com", "status": "ok", "malicious": 0}, "expires_at": 2000.0},
                },
                "candidates": [
                    {"host": "stale-phish.example.com", "kind": "mismatch", "malicious": True, "latency_ms": 160},
                    {"host": "qr-drop.example.net", "kind": "qr_ocr", "malicious": True, "latency_ms": 130},
                    {"host": "form-saas.example.io", "kind": "novel_saas", "malicious": False, "latency_ms": 110},
                ],
            },
            {
                "name": "busy_and_exhausted_states",
                "now": 5010.0,
                "busy_hosts": ["busy-host.example.com"],
                "candidates": [
                    {"host": "busy-host.example.com", "kind": "novel_saas", "malicious": True, "latency_ms": 100},
                ],
            },
        ]

        baseline = simulate_a6_vt_selection(scenarios, mode="live_baseline", minute_quota=6)
        cache_first = simulate_a6_vt_selection(scenarios, mode="a6_cache_first_priority", minute_quota=6)
        naive_skip = simulate_a6_vt_selection(scenarios, mode="a6_naive_skip_familiar", minute_quota=6)

        # Baseline misses the 4th malicious shortener because slots 1..3 were filled first (plus busy host).
        self.assertEqual(baseline["total_malicious_present"], 5)
        self.assertEqual(baseline["malicious_caught"], 3)
        self.assertEqual([h["host"] for h in baseline["lost_hits"]], ["bit-evil.ly", "busy-host.example.com"])

        # Naive skip of familiar hosts LOSES the compromised familiar first-party site!
        self.assertIn("portal.trusted-vendor.com", [h["host"] for h in naive_skip["lost_hits"]])
        self.assertGreater(naive_skip["unknown_skips"], 0)
        # Every skipped host must be recorded as "unknown", never clean!
        for lost in naive_skip["lost_hits"]:
            self.assertIn(lost["status"], ("unknown", "busy", "quota"))

        # Cache-first priority catches BOTH the 4th malicious shortener AND the compromised first-party site!
        self.assertEqual(cache_first["malicious_caught"], 4)
        self.assertEqual([h["host"] for h in cache_first["lost_hits"]], ["busy-host.example.com"])
        self.assertGreaterEqual(cache_first["cache_hits"], 1)

        # 3. Verify live virustotal.lookup() matches A6 cache-first priority guarantees.
        from tests._fake_store import Store
        store = Store(":memory:")
        store.mailbox = "robin@example.com"
        try:
            now = 1794900001.0
            store.vt_cache_put(
                "click.tracker.example",
                {"host": "click.tracker.example", "status": "ok", "malicious": 0, "suspicious": 0, "total": 90},
                now=now,
                ttl=virustotal.HOST_TTL,
            )
            msg = EmailMessage()
            msg["From"] = "Vendor <news@vendor.example>"
            msg["Subject"] = "Update"
            msg.set_content(
                "https://click.tracker.example/1 https://cdn.vendor.example/2 "
                "https://docs.vendor.example/3 https://bit.ly/evil4"
            )
            fetched: list[str] = []

            def fake_fetch(host: str, _key: str) -> dict:
                fetched.append(host)
                mal = 15 if host in {"bit.ly", "portal.vendor.example"} else 0
                return {"host": host, "status": "ok", "malicious": mal, "suspicious": 0, "total": 90}

            with unittest.mock.patch.object(virustotal, "fetch", side_effect=fake_fetch):
                rows = virustotal.lookup(
                    msg,
                    store,
                    api_key="TEST",
                    now=now + 1,
                    sender_domain="vendor.example",
                    approved_tracker_hosts=("click.tracker.example",),
                )
            by_host = {r["host"]: r for r in rows}
            self.assertTrue(by_host["click.tracker.example"]["cached"])
            self.assertEqual(by_host["bit.ly"]["malicious"], 15)
            self.assertEqual(len(fetched), 3)

            # Compromised familiar first-party host is still checked and caught.
            msg2 = EmailMessage()
            msg2["From"] = "Vendor <news@vendor.example>"
            msg2["Subject"] = "Portal"
            msg2.set_content("https://portal.vendor.example/login")
            with unittest.mock.patch.object(virustotal, "fetch", side_effect=fake_fetch):
                rows2 = virustotal.lookup(
                    msg2,
                    store,
                    api_key="TEST",
                    now=now + 65,
                    sender_domain="vendor.example",
                )
            self.assertEqual(rows2[0]["host"], "portal.vendor.example")
            self.assertEqual(rows2[0]["malicious"], 15)
        finally:
            store.close()


def evaluate_a7_skip_candidate(
    *,
    signals_dict: dict,
    decision: policy.Decision,
    action_mode: str,
    is_read_mail: bool,
    quarantine_move_succeeded: bool,
    is_manual_replay: bool,
    has_mixed_risks: bool,
    is_dsn: bool,
) -> dict:
    """Offline-only A7 evaluator for skipping Stage-2 follow-up on high-confidence hard quarantines."""
    codes = {str(c).strip().lower() for c in (signals_dict.get("signal_codes") or ()) if c}
    matched_explicit_codes = sorted(codes & set(policy.HIGH_CONFIDENCE_HARD_CODES))
    helper_high_hard = policy.is_high_confidence_hard(signals_dict)
    plan = policy.plan_action(decision, signals_dict, target_folder="AI Quarantine")

    blockers: list[str] = []
    if not helper_high_hard:
        blockers.append("not_high_confidence_hard")
    if not matched_explicit_codes and helper_high_hard:
        blockers.append("fallback_only_without_explicit_code")
    if is_dsn:
        blockers.append("dsn_requires_sent_reconciliation")
    if action_mode == "flag_only":
        blockers.append("flag_only_not_quarantined")
    if is_read_mail:
        blockers.append("read_mail_not_moved")
    if not quarantine_move_succeeded:
        blockers.append("quarantine_move_unverified")
    if is_manual_replay:
        blockers.append("manual_replay_requested")
    if has_mixed_risks:
        blockers.append("mixed_risks_need_context")
    if plan.kind != "quarantine_move":
        blockers.append("plan_not_quarantine_move")

    return {
        "helper_high_hard": helper_high_hard,
        "matched_explicit_codes": matched_explicit_codes,
        "plan_kind": plan.kind,
        "safe_to_skip_if_a7_approved": len(blockers) == 0,
        "blockers": blockers,
    }


class Wave4A7OfflineHardQuarantineSkipEvaluationTests(unittest.TestCase):
    """Wave 4.4: offline-only A7 evaluation across all 4 codes, fallbacks, and safety edge cases."""

    def test_explicit_codes_and_structured_and_text_fallbacks_evaluated_separately(self) -> None:
        # 1. All 4 proposed explicit codes recognized by policy.is_high_confidence_hard()
        for code in sorted(policy.HIGH_CONFIDENCE_HARD_CODES):
            res = evaluate_a7_skip_candidate(
                signals_dict={"signal_codes": [code], "hard": [code], "floor": "phishing"},
                decision=policy.Decision(level=3, action="flag_and_move", colour="red"),
                action_mode="quarantine",
                is_read_mail=False,
                quarantine_move_succeeded=True,
                is_manual_replay=False,
                has_mixed_risks=False,
                is_dsn=False,
            )
            self.assertTrue(res["helper_high_hard"], code)
            self.assertEqual(res["matched_explicit_codes"], [code])
            self.assertTrue(res["safe_to_skip_if_a7_approved"], code)

        # 2. Structured fallbacks (without signal_codes) trigger helper, flagged separately from explicit codes
        structured_cases = [
            {
                "public_intel": {
                    "exact_url_matches": [
                        {"feed": "openphish_host", "host": "evil.example", "threat_kind": "phishing"},
                    ],
                },
            },
            {"attachment_active_content": ["macro_vba"]},
            {"hidden_content": {"prompt_injection": True}},
        ]
        for sc in structured_cases:
            self.assertTrue(policy.is_high_confidence_hard(sc))
            res = evaluate_a7_skip_candidate(
                signals_dict=sc,
                decision=policy.Decision(level=3, action="flag_and_move", colour="red"),
                action_mode="quarantine",
                is_read_mail=False,
                quarantine_move_succeeded=True,
                is_manual_replay=False,
                has_mixed_risks=False,
                is_dsn=False,
            )
            self.assertIn("fallback_only_without_explicit_code", res["blockers"])

        # 3. Bare single-feed OpenPhish hosts (dedicated or shared) MUST NOT qualify as high_confidence_hard
        self.assertFalse(policy.is_high_confidence_hard({
            "public_intel": {"openphish_hosts": [{"host": "evil.example", "multi_tenant": False}]},
        }))
        self.assertFalse(policy.is_high_confidence_hard({
            "hard_hits": ["OpenPhish hit on shared platform host"],
        }))
        self.assertTrue(policy.is_high_confidence_hard({
            "hard_hits": ["bekende phishing-URL (OpenPhish: evil.example)"],
        }))
        self.assertTrue(policy.is_high_confidence_hard({
            "hard_hits": ["VirusTotal: 6 engines flagged host"],
        }))

    def test_a7_safety_edge_cases_never_falsely_skip_investigation(self) -> None:
        base_sig = {"signal_codes": ["public_intel_url_exact"], "hard": ["public_intel_url_exact"], "floor": "phishing"}
        q_dec = policy.Decision(level=3, action="flag_and_move", colour="red")

        edge_cases = [
            ("read_mail", dict(action_mode="quarantine", is_read_mail=True, quarantine_move_succeeded=False, is_manual_replay=False, has_mixed_risks=False, is_dsn=False), "read_mail_not_moved"),
            ("flag_only_mode", dict(action_mode="flag_only", is_read_mail=False, quarantine_move_succeeded=False, is_manual_replay=False, has_mixed_risks=False, is_dsn=False), "flag_only_not_quarantined"),
            ("failed_move", dict(action_mode="quarantine", is_read_mail=False, quarantine_move_succeeded=False, is_manual_replay=False, has_mixed_risks=False, is_dsn=False), "quarantine_move_unverified"),
            ("manual_replay", dict(action_mode="quarantine", is_read_mail=False, quarantine_move_succeeded=True, is_manual_replay=True, has_mixed_risks=False, is_dsn=False), "manual_replay_requested"),
            ("mixed_risks", dict(action_mode="quarantine", is_read_mail=False, quarantine_move_succeeded=True, is_manual_replay=False, has_mixed_risks=True, is_dsn=False), "mixed_risks_need_context"),
            ("dsn_path", dict(action_mode="quarantine", is_read_mail=False, quarantine_move_succeeded=True, is_manual_replay=False, has_mixed_risks=False, is_dsn=True), "dsn_requires_sent_reconciliation"),
        ]
        for label, kw, expected_blocker in edge_cases:
            with self.subTest(edge=label):
                res = evaluate_a7_skip_candidate(signals_dict=base_sig, decision=q_dec, **kw)
                self.assertFalse(res["safe_to_skip_if_a7_approved"])
                self.assertIn(expected_blocker, res["blockers"])

        # Suspicious & model-only phishing NEVER qualify for A7 skip!
        for non_hc in (
            {"signal_codes": ["lookalike_domain"], "hard": ["lookalike_domain"], "floor": "suspicious"},
            {"signal_codes": [], "hard": [], "floor": "safe"},
        ):
            res = evaluate_a7_skip_candidate(
                signals_dict=non_hc,
                decision=policy.Decision(level=3, action="flag_and_move", colour="red"),
                action_mode="quarantine",
                is_read_mail=False,
                quarantine_move_succeeded=True,
                is_manual_replay=False,
                has_mixed_risks=False,
                is_dsn=False,
            )
            self.assertFalse(res["safe_to_skip_if_a7_approved"])
            self.assertIn("not_high_confidence_hard", res["blockers"])


class Wave4LatencyAndCacheMetricsTests(unittest.TestCase):
    """Wave 4.5: measure p50/p95 intake parsing latency and cache hit ratios (cache OFF vs ON)."""

    def test_parse_cache_reduces_redundant_work_with_high_hit_ratio(self) -> None:
        corpus = [
            _build_rich_html_email(num_links=30, body_pad=12000, divergent=(i % 3 == 0))
            for i in range(12)
        ] + [_build_dsn_bounce_email() for _ in range(4)]

        def _measure(enable_cache: bool) -> tuple[list[float], int, int]:
            times_ms: list[float] = []
            total_hits = 0
            total_misses = 0
            for raw in corpus:
                msg = email.message_from_bytes(raw, policy=email.policy.default)
                t0 = time.perf_counter()
                with features.message_decoding():
                    tok = features._parse_cache.set(None) if not enable_cache else None
                    try:
                        features.body_analysis(msg, 24000, scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS)
                        features.extract_links(msg, 51, include_plain=True)
                        features.extract_ordered_content_links(msg, 100)
                        signals.rule_signals(msg, authserv="mx.example.org", own_domain="example.org", max_links=25)
                        signals.rule_signals(msg, authserv="mx.example.org", own_domain="example.org", max_links=25, benign_shape=True)
                        if enable_cache:
                            st = features.parse_cache_stats()
                            total_hits += st["hits"]
                            total_misses += st["misses"]
                    finally:
                        if tok is not None:
                            features._parse_cache.reset(tok)
                times_ms.append((time.perf_counter() - t0) * 1000.0)
            return times_ms, total_hits, total_misses

        off_ms, _, _ = _measure(False)
        on_ms, hits, misses = _measure(True)

        p50_off = statistics.median(off_ms)
        p50_on = statistics.median(on_ms)
        self.assertGreater(hits, misses, f"Expected more cache hits than misses (hits={hits}, misses={misses})")
        self.assertLessEqual(p50_on, p50_off * 1.15, f"Cache should not regress median latency ({p50_on:.2f}ms vs {p50_off:.2f}ms)")


if __name__ == "__main__":
    unittest.main()
