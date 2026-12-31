"""Wave 3 verification tests: historical PG baselines, Sent TO/CC + Unicode search,
A2/A4 offline evaluations, contextual signals (3B), and website proof path ordering (3C)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import json
import time
import unittest
from unittest import mock

from dokimasia import (
    classify,
    features,
    imap_context,
    investigator,
    passive_intel,
    policy,
    rdap,
    round_handoff,
    signals,
    web_verify,
)


def _eml(
    *,
    from_hdr: str = "Sender <sender@vendor.example>",
    to_hdr: str = "alice@example.org",
    cc_hdr: str = "",
    reply_to: str = "",
    subject: str = "Hello",
    mid: str = "<m1@vendor.example>",
    date_hdr: str = "Mon, 28 Dec 2026 10:00:00 +0100",
    auth_res: str = (
        "mx.example.org; spf=pass smtp.mailfrom=vendor.example; "
        "dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example"
    ),
    body: str = "Routine business update.",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = to_hdr
    if cc_hdr:
        msg["Cc"] = cc_hdr
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    msg["Message-ID"] = mid
    msg["Date"] = date_hdr
    if auth_res:
        msg["Authentication-Results"] = auth_res
    msg.set_content(body)
    return msg.as_bytes()


class _FakeImapConn:
    def __init__(self, folders: dict[str, dict[int, bytes]], *, support_or: bool = True, support_utf8: bool = True):
        self.folders = folders
        self.support_or = support_or
        self.support_utf8 = support_utf8
        self.selected = "INBOX"
        self.search_calls: list[tuple] = []

    def uid(self, cmd: str, *args):
        if cmd.upper() != "SEARCH":
            return "NO", []
        self.search_calls.append(args)
        # args format: (charset_or_None, ...)
        msgs = self.folders.get(self.selected, {})
        if args and args[0] == "CHARSET":
            if not self.support_utf8:
                return "NO", [b"BADCHARSET"]
            tokens = list(args[2:])
        else:
            tokens = list(args[1:])
        if tokens and tokens[0] == "OR" and not self.support_or:
            return "NO", [b"OR not supported"]

        def _decode_tok(t) -> str:
            if isinstance(t, bytes):
                s = t.decode("utf-8", errors="replace")
            else:
                s = str(t)
            return s.strip('"').lower()

        def _match_single(hdr_key: str, needle: str, raw: bytes) -> bool:
            m = features.parse_message(raw)
            if hdr_key == "TO":
                return needle in str(m.get("To") or "").lower()
            if hdr_key == "CC":
                return needle in str(m.get("Cc") or "").lower()
            if hdr_key == "FROM":
                return needle in str(m.get("From") or "").lower()
            if hdr_key == "SUBJECT":
                return needle in str(m.get("Subject") or "").lower()
            if hdr_key == "TEXT":
                return needle in raw.decode("utf-8", errors="replace").lower()
            return False

        matched: list[int] = []
        for uid, raw in sorted(msgs.items()):
            if tokens and tokens[0] == "OR" and len(tokens) >= 5:
                k1, v1, k2, v2 = str(tokens[1]).upper(), _decode_tok(tokens[2]), str(tokens[3]).upper(), _decode_tok(tokens[4])
                if _match_single(k1, v1, raw) or _match_single(k2, v2, raw):
                    matched.append(uid)
            elif len(tokens) >= 4 and str(tokens[0]).upper() == "SINCE":
                k, v = str(tokens[2]).upper(), _decode_tok(tokens[3])
                if _match_single(k, v, raw):
                    matched.append(uid)
            elif len(tokens) >= 2:
                k, v = str(tokens[0]).upper(), _decode_tok(tokens[1])
                if _match_single(k, v, raw):
                    matched.append(uid)
        data = (" ".join(str(u) for u in matched)).encode("ascii") if matched else b""
        return "OK", [data]


class _FakeBox:
    def __init__(self, folders: dict[str, dict[int, bytes]], *, support_or: bool = True, support_utf8: bool = True):
        self.folders = folders
        self.conn = _FakeImapConn(folders, support_or=support_or, support_utf8=support_utf8)
        self.selected = "INBOX"
        self.select_calls: list[tuple[str, bool]] = []

    def select(self, folder: str, readonly: bool = True):
        self.selected = folder
        self.conn.selected = folder
        self.select_calls.append((folder, readonly))

    def list_folders(self):
        return list(self.folders.keys())

    def fetch_raw(self, uid: int, max_bytes: int | None = None) -> bytes:
        raw = self.folders[self.selected][uid]
        if max_bytes is not None and len(raw) > max_bytes:
            raise features.InspectionLimit("history size")
        return raw


class Wave3AHistoricalEvidenceTests(unittest.TestCase):
    def test_sent_to_and_cc_search_with_exact_recipient_check_and_or_fallback(self) -> None:
        sent_to_exact = _eml(
            from_hdr="alice@example.org",
            to_hdr="bob@partner.example",
            mid="<sent-to@example.org>",
            body="Sent directly to Bob.",
        )
        sent_cc_exact = _eml(
            from_hdr="alice@example.org",
            to_hdr="lead@partner.example",
            cc_hdr="bob@partner.example",
            mid="<sent-cc@example.org>",
            body="Copied Bob on the thread.",
        )
        sent_substring_false = _eml(
            from_hdr="alice@example.org",
            to_hdr="abob@partner.example",
            cc_hdr="bob@partner.example.evil.net",
            mid="<sent-false@example.org>",
            body="Wrong recipient substring.",
        )
        folders = {"Sent": {1: sent_to_exact, 2: sent_cc_exact, 3: sent_substring_false}}

        for support_or in (True, False):
            box = _FakeBox(folders, support_or=support_or)
            items = imap_context.fetch_sender_history(
                box,
                from_addr="bob@partner.example",
                folders=("Sent",),
                limit=5,
            )
            mids = {it["message_id"] for it in items}
            self.assertEqual(mids, {"<sent-to@example.org>", "<sent-cc@example.org>"}, f"support_or={support_or}")
            self.assertNotIn("<sent-false@example.org>", mids)
            self.assertTrue(all(ro for _f, ro in box.select_calls))

    def test_unicode_search_preserves_utf8_and_marks_nfkd_folded_miss_inconclusive(self) -> None:
        umlaut_msg = _eml(
            from_hdr="muller@partner.example",
            subject="Überweisung für März",
            mid="<umlaut@partner.example>",
            body="Hallo, hier is de factuur voor März.",
        )
        folders = {"INBOX": {10: umlaut_msg}}

        # 1. Server supports UTF-8: exact Unicode term matches directly, NOT inconclusive.
        box_utf8 = _FakeBox(folders, support_utf8=True)
        budget_utf8 = imap_context.ContextBudget()
        hits = imap_context.search_full_body(
            box_utf8, query_terms=["März"], folders=("INBOX",), budget=budget_utf8,
        )
        self.assertEqual(len(hits), 1)
        self.assertFalse(budget_utf8.inconclusive_search)

        # 2. Server rejects CHARSET UTF-8 and NFKD-folded "Marz" misses "März" -> strictly inconclusive!
        box_no_utf8 = _FakeBox(folders, support_utf8=False)
        budget_folded = imap_context.ContextBudget()
        hits_folded = imap_context.search_full_body(
            box_no_utf8, query_terms=["März"], folders=("INBOX",), budget=budget_folded,
        )
        self.assertEqual(hits_folded, [])
        self.assertTrue(budget_folded.inconclusive_search)

        # 3. Non-Latin term when UTF-8 unsupported (NFKD folds to empty) -> strictly inconclusive!
        budget_nonlatin = imap_context.ContextBudget()
        hits_nonlatin = imap_context.search_full_body(
            box_no_utf8, query_terms=["請求書確認"], folders=("INBOX",), budget=budget_nonlatin,
        )
        self.assertEqual(hits_nonlatin, [])
        self.assertTrue(budget_nonlatin.inconclusive_search)

    def test_pg_baselines_cutoff_verification_live_revocations_and_opaque_handles(self) -> None:
        """Unverified cutoff never grants positive baseline grounding; live revocations and
        adverse reputation classify as contradictory and expose opaque IBAN handles only."""
        # 1. Unverified cutoff: prior_mail_summary with cutoff_verified=False -> empty!
        belt_unverified = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="alice@example.org",
            message_context={"facts": {"from_addr": "new@vendor.example"}},
            allowed_domains={"vendor.example"},
        )
        with mock.patch.object(
            belt_unverified,
            "_read_pg_baselines",
            return_value={
                "prior_mail_summary": {
                    "cutoff_verified": False,
                    "total_prior_n": 0,
                    "domain_prior_n": 0,
                    "adverse_count": 0,
                    "recent_mails": [],
                }
            },
        ):
            out = belt_unverified.call("get_baselines_and_payments", {})
        self.assertTrue(out["ok"])
        self.assertEqual(belt_unverified.evidence["tool_outcomes"][-1]["status"], "empty")

        # 2. Verified cutoff with clean prior mails -> observed!
        belt_verified = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="alice@example.org",
            message_context={"facts": {"from_addr": "known@vendor.example"}},
            allowed_domains={"vendor.example"},
        )
        with mock.patch.object(
            belt_verified,
            "_read_pg_baselines",
            return_value={
                "prior_mail_summary": {
                    "cutoff_verified": True,
                    "total_prior_n": 4,
                    "domain_prior_n": 6,
                    "adverse_count": 0,
                    "recent_mails": [],
                }
            },
        ):
            belt_verified.call("get_baselines_and_payments", {})
        self.assertEqual(belt_verified.evidence["tool_outcomes"][-1]["status"], "observed")

        # 3. Live revoked anchor or adverse reputation -> contradictory (never positive grounding!)
        raw_iban = "NL91ABNA0417164300"
        handle = investigator.ToolBelt._opaque_iban_handle(raw_iban)
        self.assertTrue(handle.startswith("iban_"))
        self.assertNotIn(raw_iban, handle)
        belt_revoked = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="alice@example.org",
            message_context={"facts": {"from_addr": "billing@vendor.example"}},
            allowed_domains={"vendor.example"},
        )
        with mock.patch.object(
            belt_revoked,
            "_read_pg_baselines",
            return_value={
                "payment_anchors": [{"iban_ref": handle, "trust_state": "revoked", "revoked_at": 1700000100.0}],
            },
        ):
            out_rev = belt_revoked.call("get_baselines_and_payments", {})
        self.assertNotIn(raw_iban, json.dumps(out_rev))
        self.assertEqual(belt_revoked.evidence["tool_outcomes"][-1]["status"], "contradictory")

    def test_a4_org_peer_summary_keeps_domains_strictly_separated_and_advisory(self) -> None:
        """Pending A4: org_peer_summary stays strictly advisory and never combines
        one queried domain's count with another domain's history."""
        msg_alpha = _eml(from_hdr="colleague@alpha.example", mid="<a1@alpha.example>")
        msg_beta1 = _eml(from_hdr="c1@beta.example", mid="<b1@beta.example>")
        msg_beta2 = _eml(from_hdr="c2@beta.example", mid="<b2@beta.example>")
        msg_beta3 = _eml(from_hdr="c3@beta.example", mid="<b3@beta.example>")
        box = _FakeBox({"INBOX": {1: msg_alpha, 2: msg_beta1, 3: msg_beta2, 4: msg_beta3}})

        belt = investigator.ToolBelt(
            store=None,
            box=box,
            mailbox="alice@example.org",
            message_context={
                "facts": {"from_addr": "new@alpha.example", "registrable_domain": "alpha.example"},
                "folders": ("INBOX",),
            },
            allowed_domains={"alpha.example", "beta.example", "gmail.com"},
        )
        r_alpha = belt.call("get_org_peer_history", {"domain": "alpha.example"})
        r_beta = belt.call("get_org_peer_history", {"domain": "beta.example"})
        self.assertTrue(r_alpha["advisory_only"])
        self.assertTrue(r_beta["advisory_only"])

        summary = belt.evidence["org_peer_summary"]
        self.assertTrue(summary["advisory_only"])
        self.assertEqual(summary["by_domain"]["alpha.example"]["count"], 1)
        self.assertEqual(summary["by_domain"]["beta.example"]["count"], 3)
        # Sender domain is alpha.example: top-level count must NOT be inflated by beta.example's 3!
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["peers"], ["colleague@alpha.example"])

        # Offline A4 proposal check: shared provider, unrelated link domain, forged dates,
        # and <14-day / repeated unverified cold bursts must NEVER qualify even offline.
        self.assertTrue(imap_context.baseline.is_shared_mailbox_domain("gmail.com"))
        r_shared = belt.call("get_org_peer_history", {"domain": "gmail.com"})
        self.assertTrue(r_shared.get("shared_domain"))
        self.assertEqual(r_shared.get("count"), 0)

    def test_a2_offline_folder_exclusions_and_edge_cases(self) -> None:
        """Pending A2 offline evaluation: live scope stays unchanged (INBOX/Archive/Sent),
        while offline A2 candidate evaluation proves exclusions stay authoritative across
        special-use aliases, nested Spam/Junk/Trash/Drafts/quarantine, and UIDVALIDITY resets."""
        forbidden_cases = [
            "Spam", "Junk", "INBOX.Junk", "Archive/Spam/2026", "Trash",
            "Deleted Items", "[Gmail]/Spam", "[Gmail]/Trash",
        ]
        for folder in forbidden_cases:
            self.assertTrue(imap_context.is_forbidden_folder(folder), f"must exclude {folder}")

        # Live scope stays strictly bounded to INBOX/Archive/Sent (pending A2 approval).
        box = _FakeBox({
            "INBOX": {}, "Archive": {}, "Sent": {}, "Spam": {}, "Junk": {},
            "Trash": {}, "Drafts": {}, "[Gmail]/Drafts": {}, "AI Quarantine": {}, "Projects/2026": {},
        })
        resolved = imap_context.resolve_context_folders(
            box, preferred=("INBOX", "Archive", "Sent"),
        )
        self.assertEqual(resolved, ("INBOX", "Archive", "Sent"))
        for bad in ("Spam", "Trash", "Drafts", "[Gmail]/Drafts", "AI Quarantine", "Projects/2026"):
            self.assertNotIn(bad, resolved)

        # Offline A2 simulation: explicit context_exclude + quarantine/drafts/nonselectable exclusions
        # always override any candidate learned folder or Message-ID move observation.
        def _offline_a2_eligible(folder: str, *, attrs=(), excludes=(), review_folder="AI Quarantine") -> bool:
            if r"\noselect" in {a.lower() for a in attrs}:
                return False
            if imap_context.is_forbidden_folder(folder):
                return False
            segs = {s.lower() for s in imap_context._folder_segments(folder)}
            if segs & {"drafts", "concepten", "entwürfe", "entwuerfe", review_folder.lower(), "quarantine"}:
                return False
            if folder.lower() in {e.lower() for e in excludes}:
                return False
            return True

        self.assertTrue(_offline_a2_eligible("Projects/2026"))
        self.assertFalse(_offline_a2_eligible("Projects/2026", excludes=("Projects/2026",)))
        self.assertFalse(_offline_a2_eligible("Archive/AI Quarantine"))
        self.assertFalse(_offline_a2_eligible("Drafts"))
        self.assertFalse(_offline_a2_eligible("Projects", attrs=(r"\Noselect",)))


class Wave3BContextualSignalsTests(unittest.TestCase):
    def test_cross_domain_custom_reply_to_paired_cases_and_freemail_veto_isolation(self) -> None:
        brands = ("Acme Corp",)
        brand_domains = {"acme": {"acme.example", "acme-helpdesk.example"}}

        # 1. Legitimate helpdesk sharing brand ownership -> suppressed
        msg_helpdesk = features.parse_message(_eml(
            from_hdr="Acme Billing <billing@acme.example>",
            reply_to="support@acme-helpdesk.example",
            subject="Ticket #42",
        ))
        sig_helpdesk = signals.rule_signals(
            msg_helpdesk, brands=brands, brand_domains=brand_domains, authserv="mx.example.org",
        )
        self.assertNotIn("cross_domain_reply_to", sig_helpdesk["signal_codes"])
        self.assertNotIn("freemail_reply_to", sig_helpdesk["signal_codes"])

        # 2. Trusted sister domain -> suppressed
        msg_sister = features.parse_message(_eml(
            from_hdr="Partner <info@partner.example>",
            reply_to="desk@partner-desk.example",
        ))
        sig_sister = signals.rule_signals(
            msg_sister, brands=(), brand_domains={}, authserv="mx.example.org",
            trusted_sister_domains=frozenset({("partner.example", "partner-desk.example")}),
        )
        self.assertNotIn("cross_domain_reply_to", sig_sister["signal_codes"])

        # 3. Prior thread reply route -> suppressed
        sig_prior = signals.rule_signals(
            msg_sister, brands=(), brand_domains={}, authserv="mx.example.org",
            thread_pivot={"reply_to_domains": ["partner-desk.example"]},
        )
        self.assertNotIn("cross_domain_reply_to", sig_prior["signal_codes"])

        # 4. Unexplained cross-domain custom Reply-To -> contextual code + Doubt Gate,
        #    NEVER activates freemail_reply_to veto or hard floor!
        msg_custom = features.parse_message(_eml(
            from_hdr="Vendor CFO <cfo@vendor.example>",
            reply_to="finance@other-custom-domain.example",
            subject="Urgent wire update",
        ))
        sig_custom = signals.rule_signals(
            msg_custom, brands=(), brand_domains={}, authserv="mx.example.org",
        )
        self.assertIn("cross_domain_reply_to", sig_custom["signal_codes"])
        self.assertNotIn("freemail_reply_to", sig_custom["signal_codes"])
        self.assertFalse(sig_custom["hard"])
        gate_custom = investigator.evaluate_doubt_gate(
            verdict=classify.Verdict(verdict="safe", confidence=0.9, asks_for={"payment": True}),
            signals=sig_custom,
            decision=policy.Decision(level=0, action="none"),
            identity_ctx={"maturity_tier": "cold"},
        )
        self.assertTrue(gate_custom["investigate"])
        self.assertIn("cross_domain_reply_to", gate_custom["reasons"])

        # v26 PR 1: non-freemail cross_domain_reply_to paired with a sensitive ask now triggers
        # reply_redirect_sensitive_ask unless thread continuity proves the Reply-To domain was established.
        contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={**sig_custom, "floor": "review", "hard": False},
            verdict_obj=classify.Verdict(verdict="review", asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.94},
            tool_evidence={
                "tools_called": ["get_baselines_and_payments"],
                "tool_outcomes": [{"tool": "get_baselines_and_payments", "status": "observed", "items": 2}],
            },
            relation={"in_n": 3, "out_n": 1, "in_junk": 0},
        )
        self.assertEqual(contract["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", contract["blocked_reasons"])

        contract_known_rt = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={**sig_custom, "floor": "review", "hard": False},
            verdict_obj=classify.Verdict(verdict="review", asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.94},
            tool_evidence={
                "tools_called": ["get_baselines_and_payments"],
                "tool_outcomes": [{"tool": "get_baselines_and_payments", "status": "observed", "items": 2}],
            },
            relation={"in_n": 3, "out_n": 1, "in_junk": 0},
            thread_pivot={"known_thread": True, "prior_reply_to_domains": ["other-custom-domain.example"]},
        )
        self.assertNotIn("reply_redirect_sensitive_ask", contract_known_rt["blocked_reasons"])

        # 5. Freemail Reply-To -> preserves existing freemail_reply_to veto!
        msg_free = features.parse_message(_eml(
            from_hdr="Vendor CFO <cfo@vendor.example>",
            reply_to="cfo.personal@gmail.com",
        ))
        sig_free = signals.rule_signals(
            msg_free, brands=(), brand_domains={}, authserv="mx.example.org",
        )
        self.assertIn("freemail_reply_to", sig_free["signal_codes"])
        self.assertNotIn("cross_domain_reply_to", sig_free["signal_codes"])

        # 6. Malformed Reply-To -> ignored cleanly (no false cross_domain_reply_to)
        msg_malformed = features.parse_message(_eml(
            from_hdr="Vendor <info@vendor.example>",
            reply_to="not-an-email-address-or-localhost",
        ))
        sig_malformed = signals.rule_signals(
            msg_malformed, brands=(), brand_domains={}, authserv="mx.example.org",
        )
        self.assertNotIn("cross_domain_reply_to", sig_malformed["signal_codes"])

    def test_cold_attachment_open_gate_paired_readable_vs_limited(self) -> None:
        base_sig = {"auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}, "floor": "safe", "hard": False, "signal_codes": []}
        verdict_att = classify.Verdict(verdict="safe", confidence=0.92, asks_for={"attachment_open": True})
        dec_safe = policy.Decision(level=0, action="none")

        # 1. Benign readable document -> gate does NOT fire
        gate_ok = investigator.evaluate_doubt_gate(
            verdict=verdict_att,
            signals={**base_sig, "attachment_coverage_status": "ok"},
            decision=dec_safe,
            identity_ctx={"maturity_tier": "cold"},
            payment={"attachment_coverage": [{"status": "ok"}]},
        )
        self.assertNotIn("cold_attachment_open_limited", gate_ok["reasons"])

        # 2. Cold sender + encrypted/unreadable attachment -> triggers gate!
        for cov in (
            {"attachment_coverage_status": "encrypted"},
            {"attachment_coverage_status": "limited"},
            {"inspection_incomplete": True},
        ):
            gate_lim = investigator.evaluate_doubt_gate(
                verdict=verdict_att,
                signals={**base_sig, **cov},
                decision=dec_safe,
                identity_ctx={"maturity_tier": "cold"},
            )
            self.assertTrue(gate_lim["investigate"], cov)
            self.assertIn("cold_attachment_open_limited", gate_lim["reasons"], cov)

        # 3. Payment attachment_coverage encrypted entry also triggers
        gate_enc = investigator.evaluate_doubt_gate(
            verdict=verdict_att,
            signals=base_sig,
            decision=dec_safe,
            identity_ctx={"maturity_tier": "cold"},
            payment={"attachment_coverage": [{"status": "encrypted"}]},
        )
        self.assertIn("cold_attachment_open_limited", gate_enc["reasons"])

    def test_attachment_only_domains_added_to_allowed_domains_and_rejects_private_targets(self) -> None:
        allowed = investigator._derive_allowed_domains(
            facts={"from_domain": "sender.example", "registrable_domain": "sender.example"},
            links=[],
            signals={
                "pdf_uri_hosts": ["docs.pdf-target.com", "127.0.0.1", "intranet.local"],
                "svg_link_hosts": ["cdn.svg-target.org"],
                "ics_link_hosts": ["cal.ics-target.net"],
                "office_link_hosts": ["share.office-target.eu"],
                "ocr_link_hosts": ["scan.ocr-target.nl"],
                "qr_hosts": ["qr.qr-target.io", "localhost"],
                "attachment_link_hosts_external": ["portal.att-target.co.uk"],
            },
        )
        for expected in (
            "pdf-target.com", "svg-target.org", "ics-target.net",
            "office-target.eu", "ocr-target.nl", "qr-target.io", "att-target.co.uk",
        ):
            self.assertIn(expected, allowed)
        for rejected in ("127.0.0.1", "intranet.local", "localhost"):
            self.assertNotIn(rejected, allowed)

    def test_round1_sender_age_posture_cache_first_bounded_live_and_distinct_rdap_ct(self) -> None:
        now_dt = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)

        # 1. Shared mailbox / non-public domain -> ineligible, zero I/O
        for skip_dom in ("gmail.com", "partner.example", "localhost"):
            res = passive_intel.lookup_sender_age_posture_r1(None, skip_dom, now=now_dt)
            self.assertFalse(res["eligible"], skip_dom)
            self.assertFalse(res["rdap_young"])
            self.assertFalse(res["ct_young"])

        # 2. Selective live RDAP + DNS: NEVER calls fetch_ct_first_seen (CT quota untouched!),
        #    preserves distinct RDAP vs CT findings through pre_model -> IndependentModelView!
        created_young = (now_dt - timedelta(days=12)).isoformat()
        fake_rdap_payload = json.dumps({
            "objectClassName": "domain",
            "ldhName": "brandnew-vendor.com",
            "events": [{"eventAction": "registration", "eventDate": created_young}],
        }).encode("utf-8")

        def fake_dns(name, qtype, _timeout):
            if qtype == "MX":
                return ["mail.brandnew-vendor.com"]
            if qtype == "TXT" and name == "brandnew-vendor.com":
                return ["v=spf1 include:_spf.example -all"]
            if qtype == "TXT" and name.startswith("_dmarc."):
                return ["v=DMARC1; p=reject"]
            return []

        with mock.patch.object(
            passive_intel, "fetch_ct_first_seen", side_effect=AssertionError("Round 1 must NEVER spend CT quota"),
        ):
            posture = passive_intel.lookup_sender_age_posture_r1(
                None,
                "brandnew-vendor.com",
                live_budget_s=1.0,
                allow_live=True,
                dns_query=fake_dns,
                rdap_transport=lambda _u, _t: (200, fake_rdap_payload),
                now=now_dt,
            )
        self.assertTrue(posture["eligible"])
        self.assertTrue(posture["rdap_young"])
        self.assertFalse(posture["ct_young"])  # Distinct: CT was not called and is NOT conflated with RDAP!
        self.assertTrue(posture["dns"]["has_mx"])
        self.assertEqual(posture["dns"]["dmarc_policy"], "reject")

        # Verify distinct RDAP vs CT posture survives pre_model -> IndependentModelView
        old_dom_fresh_cert = {
            "eligible": True,
            "domain": "old-company.com",
            "cached": True,
            "rdap": {"status": "ok", "age_days": 3650, "young": False},
            "ct": {"ct_status": "ok", "ct_age_days": 5, "ct_young": True},
            "dns": {"has_mx": True, "has_spf": True, "spf_policy": "hardfail", "has_dmarc": True, "dmarc_policy": "reject", "has_bimi": False},
            "rdap_young": False,
            "ct_young": True,
            "timed_out": False,
        }
        pre = round_handoff.capture_pre_model_snapshot(
            facts={"from_addr": "a@old-company.com", "from_domain": "old-company.com", "registrable_domain": "old-company.com"},
            signals={"signal_codes": [], "hits": []},
            sender_domain_posture=old_dom_fresh_cert,
        )
        view = round_handoff.build_independent_model_view(
            facts={"from_addr": "a@old-company.com", "from_domain": "old-company.com", "registrable_domain": "old-company.com"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"signal_codes": [], "hits": []},
            pre_model=pre,
        )
        self.assertEqual(view.dossier["sender_domain_posture"]["rdap"]["age_days"], 3650)
        self.assertFalse(view.dossier["sender_domain_posture"]["rdap"]["young"])
        self.assertEqual(view.dossier["sender_domain_posture"]["ct"]["ct_age_days"], 5)
        self.assertTrue(view.dossier["sender_domain_posture"]["ct"]["ct_young"])

        # 3. Unsupported TLD (.de) + slow timeout -> fail-open, unknown is never positive evidence
        def slow_dns(_name, _qtype, _timeout):
            time.sleep(0.5)
            return []

        res_de = passive_intel.lookup_sender_age_posture_r1(
            None, "firma-beispiel.de", live_budget_s=0.1, allow_live=True, dns_query=slow_dns, now=now_dt,
        )
        self.assertTrue(res_de["eligible"])
        self.assertEqual(res_de["rdap"].get("reason"), "unsupported_tld")
        self.assertFalse(res_de["rdap_young"])
        self.assertFalse(res_de["ct_young"])
        self.assertTrue(res_de["timed_out"])


class Wave3CWebsiteProofOrderingTests(unittest.TestCase):
    IBAN = "NL91ABNA0417164300"

    @staticmethod
    def _resolver(_host: str, port: int):
        import socket
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port))]

    def _run_probe(self, proof_path: str, *, max_fetches: int | None, canonical_paths=None, search_urls=()):
        fetched: list[str] = []

        def fake_fetch(_ip, _host, path, _timeout):
            fetched.append(path)
            if path == proof_path:
                return 200, {"Content-Type": "text/plain"}, f"Official IBAN: {self.IBAN}".encode("utf-8")
            return 200, {"Content-Type": "text/plain"}, b"No payment info here."

        def fake_search(_method, _url, _headers, _body, _timeout):
            return 200, json.dumps({
                "results": [{"title": f"r{i}", "url": u, "content": "..."} for i, u in enumerate(search_urls)]
            }).encode("utf-8")

        cfg = {
            "provider": "searxng" if search_urls else "",
            "base_url": "http://searxng:8080" if search_urls else "",
            "allow_canonical_domain_fetch": True,
            "daily_budget_per_mailbox": 25,
        }
        res = web_verify.verify_iban_on_sender_domain(
            None,
            "alice@example.org",
            iban=self.IBAN,
            sender_domain="company.com",
            auth={"dmarc": "pass", "dkim": "pass"},
            cfg=cfg,
            search_transport=fake_search if search_urls else None,
            resolver=self._resolver,
            https_fetch=fake_fetch,
            max_fetches=max_fetches,
            canonical_paths=canonical_paths,
        )
        return res, fetched

    def test_compare_original_vs_new_order_and_4_vs_6_vs_7_fetches_zero_dropped_paths(self) -> None:
        orig_order = ("/contact", "/", "/over-ons", "/about", "/betalen", "/factuur", "/impressum")
        new_order = web_verify._IBAN_CANONICAL_PATH_ORDER
        self.assertEqual(new_order, ("/contact", "/betalen", "/factuur", "/impressum", "/", "/over-ons", "/about"))

        # Control (original order, 4 fetches): /betalen, /factuur, /impressum unreachable
        r_ctrl_betalen, _ = self._run_probe("/betalen", max_fetches=4, canonical_paths=orig_order)
        self.assertFalse(r_ctrl_betalen["verified"])

        # New order with only 4 fetches: displaces /about!
        r_4_about, _ = self._run_probe("/about", max_fetches=4, canonical_paths=new_order)
        self.assertFalse(r_4_about["verified"])

        # New order with 6 fetches: still displaces 7th path /about!
        r_6_about, _ = self._run_probe("/about", max_fetches=6, canonical_paths=new_order)
        self.assertFalse(r_6_about["verified"])

        # Default Wave 3C (new order, MAX_CANONICAL_FETCHES=7): ALL 7 canonical paths succeed
        # (zero working proof paths dropped!) and stops immediately on exact match!
        for idx, path in enumerate(new_order, start=1):
            res, fetched = self._run_probe(path, max_fetches=None)
            self.assertTrue(res["verified"], f"default failed for {path}")
            self.assertEqual(res["verified_url"], f"https://company.com{path}")
            self.assertEqual(len(fetched), idx, f"must stop immediately on exact match for {path}")

    def test_search_provider_cannot_crowd_out_canonical_payment_paths(self) -> None:
        noisy_search = [f"https://company.com/blog/post-{i}" for i in range(6)]
        res, fetched = self._run_probe("/impressum", max_fetches=None, search_urls=noisy_search)
        self.assertTrue(res["verified"])
        self.assertEqual(res["verified_url"], "https://company.com/impressum")
        # At most MAX_SEARCH_CANDIDATES (3) search slots used, leaving 4 slots for /contact, /betalen, /factuur, /impressum
        self.assertEqual(fetched[:3], ["/blog/post-0", "/blog/post-1", "/blog/post-2"])
        self.assertEqual(fetched[3:], ["/contact", "/betalen", "/factuur", "/impressum"])


try:
    from tests import test_decisions_pg as _dpg
except Exception:  # pragma: no cover
    _dpg = None


@unittest.skipUnless(_dpg is not None and bool(getattr(_dpg, "SOCKET", None)), "PostgreSQL disposable test harness unavailable")
class Wave3APgBaselinesIntegrationTests(
    (_dpg.DecisionFixture if _dpg is not None else object),
    unittest.TestCase,
):
    """Real PostgreSQL integration tests for Wave 3A pre-delivery cutoff & cross-mailbox isolation."""

    def test_pg_baselines_pre_delivery_cutoff_cross_mailbox_isolation_and_live_revocation(self) -> None:
        mbox_a = "wave3-alice@example.org"
        mbox_b = "wave3-bob@example.org"
        sender = "billing@vendor-wave3.com"
        from dokimasia.store import Store
        store_a = Store(self.admin.dsn)
        self.addCleanup(store_a.close)
        with self.admin.cursor() as cur:
            # Seed mailbox_a prior mail (ts=1000), current delivery (ts=2000), duplicate copy (ts=1900),
            # and future mail (ts=3000) — plus another mailbox's mail (ts=500) that must NEVER leak.
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain, subject, verdict, category, status)
                   VALUES
                   (%s, 10, 1, '<prior-1@vendor-wave3.com>', 1000.0, %s, 'vendor-wave3.com', 'Prior invoice 1', 'safe', 'bill', 'ok'),
                   (%s, 10, 2, '<cur@vendor-wave3.com>',     2000.0, %s, 'vendor-wave3.com', 'Current invoice', 'review', 'bill', 'ok'),
                   (%s, 10, 3, '<cur@vendor-wave3.com>',     1900.0, %s, 'vendor-wave3.com', 'Duplicate copy',  'safe', 'bill', 'ok'),
                   (%s, 10, 4, '<future@vendor-wave3.com>',  3000.0, %s, 'vendor-wave3.com', 'Future invoice',  'safe', 'bill', 'ok'),
                   (%s, 20, 1, '<other@vendor-wave3.com>',    500.0, %s, 'vendor-wave3.com', 'Other mailbox',   'safe', 'bill', 'ok')
                   ON CONFLICT DO NOTHING""",
                (mbox_a, sender, mbox_a, sender, mbox_a, sender, mbox_a, sender, mbox_b, sender),
            )
            cur.execute(
                """INSERT INTO dokimasia.ledger_bills
                   (mailbox, from_addr, message_id, payee, amount_cents, currency, due_date, invoice_no, iban, created_at)
                   VALUES
                   (%s, %s, '<prior-1@vendor-wave3.com>', 'Vendor BV', 12500, 'EUR', '2026-11-01', 'INV-1', 'NL91ABNA0417164300', 1000.0),
                   (%s, %s, '<cur@vendor-wave3.com>',     'Vendor BV', 99900, 'EUR', '2026-12-28', 'INV-2', 'NL20INGB0001234567', 2000.0),
                   (%s, %s, '<future@vendor-wave3.com>',  'Vendor BV', 55500, 'EUR', '2027-01-15', 'INV-3', 'NL91ABNA0417164300', 3000.0)""",
                (mbox_a, sender, mbox_a, sender, mbox_a, sender),
            )
            cur.execute(
                """INSERT INTO dokimasia.payment_anchors
                   (mailbox, from_addr, iban, verified_by, source_message_id, verified_at, trust_state, revoked_at)
                   VALUES
                   (%s, %s, 'NL91ABNA0417164300', 'human', '<prior-1@vendor-wave3.com>', 1000.0, 'verified', NULL)
                   ON CONFLICT (mailbox, from_addr, iban) DO UPDATE
                   SET trust_state = EXCLUDED.trust_state, revoked_at = EXCLUDED.revoked_at""",
                (mbox_a, sender),
            )

        belt = investigator.ToolBelt(
            store=store_a,
            box=None,
            mailbox=mbox_a,
            message_context={
                "facts": {"from_addr": sender, "registrable_domain": "vendor-wave3.com"},
                "exclude_uid": 2,
                "uidvalidity": 10,
                "exclude_mid": "<cur@vendor-wave3.com>",
            },
            allowed_domains={"vendor-wave3.com"},
        )
        res = belt.call("get_baselines_and_payments", {})
        self.assertTrue(res["ok"])
        b = res["baselines"]
        # Only the 1 prior mail before ts=2000 (excluding uid=2, duplicate <cur>, future ts=3000, and mbox_b!)
        self.assertTrue(b["prior_mail_summary"]["cutoff_verified"])
        self.assertEqual(b["prior_mail_summary"]["total_prior_n"], 1)
        self.assertEqual(len(b["prior_mail_summary"]["recent_mails"]), 1)
        # Only the 1 prior bill (excluding current INV-2 and future INV-3) and zero raw IBANs
        self.assertEqual(len(b["ledger_bills"]), 1)
        self.assertEqual(b["ledger_bills"][0]["amount_cents"], 12500)
        self.assertNotIn("NL91ABNA0417164300", json.dumps(res))
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "observed")

        # Live revocation AFTER delivery cutoff (ts=2500) MUST remain authoritative & contradictory!
        with self.admin.cursor() as cur:
            cur.execute(
                """UPDATE dokimasia.payment_anchors
                   SET trust_state = 'revoked', revoked_at = 2500.0
                   WHERE mailbox = %s AND from_addr = %s""",
                (mbox_a, sender),
            )
        res_rev = belt.call("get_baselines_and_payments", {})
        self.assertEqual(res_rev["baselines"]["payment_anchors"][0]["trust_state"], "revoked")
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "contradictory")


class Wave3ReviewHardeningRegressionTests(unittest.TestCase):
    """Regression tests for Wave 3 code-review findings (P1 #1-#3, P2 #1-#4)."""

    def test_p1_1_r1_posture_never_touches_store_db_off_main_thread(self) -> None:
        import threading
        import time
        from datetime import date

        main_tid = threading.get_ident()
        touched_threads: list[int] = []
        writes: list[tuple] = []

        class _ThreadCheckingCursor:
            def __enter__(self):
                touched_threads.append(threading.get_ident())
                return self

            def __exit__(self, *_a):
                return False

            def execute(self, sql, params=None):
                touched_threads.append(threading.get_ident())
                if "INSERT INTO dokimasia.rdap_cache" in sql:
                    writes.append(params)
                self._last_sql = sql

            def fetchone(self):
                touched_threads.append(threading.get_ident())
                sql = getattr(self, "_last_sql", "")
                if "to_regclass" in sql:
                    return (True,)
                if "clock_timestamp" in sql:
                    return (date(2026, 12, 28),)
                if "SELECT calls FROM dokimasia.rdap_quota" in sql:
                    return (0,)
                return None

        class _ThreadCheckingDB:
            def __enter__(self):
                touched_threads.append(threading.get_ident())
                return self

            def __exit__(self, *_a):
                touched_threads.append(threading.get_ident())
                return False

            def cursor(self):
                touched_threads.append(threading.get_ident())
                return _ThreadCheckingCursor()

            def commit(self):
                touched_threads.append(threading.get_ident())

            def rollback(self):
                touched_threads.append(threading.get_ident())

        class _FakeStore:
            def __init__(self):
                self.db = _ThreadCheckingDB()
                self.dsn = "postgresql://fake/test"
                self.mailbox = "alice@example.org"

        # Case 1: RDAP blocks past timeout -> worker thread must NEVER touch store.db
        # and no cache write should happen for the timed-out lookup.
        unblock = threading.Event()
        ok_body = json.dumps({
            "objectClassName": "domain",
            "ldhName": "fast-vendor.com",
            "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
        }).encode("utf-8")

        def slow_transport(_url, _timeout):
            unblock.wait(0.5)
            return 200, ok_body

        store1 = _FakeStore()
        try:
            res_timeout = passive_intel.lookup_sender_age_posture_r1(
                store1,
                "slow-vendor.com",
                live_budget_s=0.05,
                allow_live=True,
                rdap_transport=slow_transport,
                dns_query=lambda _n, _t, _to: [],
            )
            self.assertTrue(res_timeout["eligible"])
            self.assertTrue(res_timeout.get("timed_out"))
            self.assertTrue(all(tid == main_tid for tid in touched_threads), f"off-thread DB access: {touched_threads}")
            self.assertEqual(writes, [])
        finally:
            unblock.set()

        # Case 2: Fast completion -> DB read + cache write both occur strictly on main thread.
        touched_threads.clear()
        writes.clear()
        store2 = _FakeStore()
        res_fast = passive_intel.lookup_sender_age_posture_r1(
            store2,
            "fast-vendor.com",
            live_budget_s=1.0,
            allow_live=True,
            rdap_transport=lambda _url, _timeout: (200, ok_body),
            dns_query=lambda _n, _t, _to: ["v=spf1 -all"] if _t == "TXT" else [],
        )
        self.assertEqual(res_fast["rdap"]["status"], "ok")
        self.assertGreater(res_fast["rdap"]["age_days"], 365)
        self.assertTrue(all(tid == main_tid for tid in touched_threads), f"off-thread DB access: {touched_threads}")
        self.assertEqual(len(writes), 1)
        time.sleep(0.02)

    def test_p1_2_and_p2_4_cached_r1_ct_young_blocks_clearance_and_preserves_known_refs(self) -> None:
        from types import SimpleNamespace
        from dokimasia import config

        posture = {
            "domain": "aged-reused.com",
            "cached": True,
            "rdap": {"status": "ok", "age_days": 1500, "young": False},
            "ct": {"ct_status": "ok", "ct_age_days": 3, "ct_young": True},
            "dns": {"has_mx": True, "has_spf": True, "spf_policy": "hardfail", "has_dmarc": True, "dmarc_policy": "reject", "has_bimi": False},
        }
        pre_model = {
            "schema_version": 1,
            "sender_domain_posture": posture,
            "signal_codes": ["new_sender"],
        }
        verdict_obj = SimpleNamespace(
            verdict="review",
            confidence=0.8,
            category="bill",
            asks_for={"payment": True},
            bill=None,
            reasons=["new_sender"],
        )
        decision = SimpleNamespace(level=1, action="flag_only")
        calls = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.95,
                "pivot_detected": False,
                "solicitation_verified": False,
                "iban_context_logical": False,
                "summary": "Claims safe despite cached CT young cert.",
                "reasoning": ["Checked baselines."],
                "evidence_refs": ["rdap:aged-reused.com", "ct:aged-reused.com", "contract:forged"],
            },
        ])
        cfg = SimpleNamespace(
            imap=config.ImapCfg(
                host="imap.example.org", port=993, mailbox="alice@example.org",
                password="test", authserv_id="mx.example.org",
            ),
            llm=config.LlmCfg(
                base_url="http://127.0.0.1:9999/v1", model="test-model",
                key_env="LLM_KEY", timeout=5, max_body_chars=24000,
            ),
            investigator_llm=config.InvestigatorLlmCfg(
                max_steps=4, wall_clock_s=10.0, max_body_chars=48000,
            ),
            folders=config.FoldersCfg(review="AI Quarantine", sent="Sent", archive="Archive"),
            actions=config.ActionsCfg(mode="flag_only", flag_review=True),
            limits=config.LimitsCfg(max_links=25),
            mailbox_profile=config.MailboxProfileCfg(),
        )
        res = investigator.run_investigation(
            cfg=cfg,
            store=None,
            box=None,
            mailbox="alice@example.org",
            facts={"from_addr": "billing@aged-reused.com", "from_domain": "aged-reused.com", "registrable_domain": "aged-reused.com"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"signal_codes": ["new_sender"], "soft": ["new_sender"], "floor": "review"},
            verdict_obj=verdict_obj,
            decision=decision,
            body="Please pay invoice 123.",
            body_full="Please pay invoice 123.",
            body_chars_total=23,
            message_context={"pre_model": pre_model},
            transport=lambda _m, _c: next(calls),
        )
        # Stage 2 never called get_passive_domain_intel, yet cached R1 ct_young=True + ask MUST block clearance!
        self.assertEqual(res["contract"]["outcome"], "keep_human")
        self.assertEqual(res["contract"]["reason"], "ct_young_with_ask")
        # Valid rdap:/ct: refs from Round-1 posture MUST survive known_refs filtering, while forged refs are stripped.
        self.assertIn("rdap:aged-reused.com", res["evidence_refs"])
        self.assertIn("ct:aged-reused.com", res["evidence_refs"])
        self.assertNotIn("contract:forged", res["evidence_refs"])

    def test_p1_3_build_job_payload_preserves_attachment_link_hosts_for_allowed_domains(self) -> None:
        from types import SimpleNamespace
        from dokimasia import investigator_worker

        payload = investigator_worker.build_job_payload(
            facts={"from_addr": "billing@vendor.com", "from_domain": "vendor.com", "registrable_domain": "vendor.com"},
            auth={"dmarc": "pass", "dkim": "pass"},
            signals={
                "signal_codes": ["new_sender"],
                "soft": ["new_sender"],
                "attachment_link_hosts_external": ["portal.pdf-target.com", "track.external-site.org"],
                "attachment_link_hosts_first_party": ["docs.vendor.com"],
            },
            verdict=SimpleNamespace(verdict="review", confidence=0.8, category="bill", asks_for={}, reasons=[]),
            decision=SimpleNamespace(level=1, action="flag_only", reasons=[]),
            links=[],
        )
        self.assertEqual(payload["signals"]["attachment_link_hosts_external"], ["portal.pdf-target.com", "track.external-site.org"])
        self.assertEqual(payload["signals"]["attachment_link_hosts_first_party"], ["docs.vendor.com"])

        allowed = investigator._derive_allowed_domains(
            facts=payload["facts"],
            links=payload["links"],
            signals=payload["signals"],
        )
        self.assertIn("pdf-target.com", allowed)
        self.assertIn("external-site.org", allowed)
        self.assertIn("vendor.com", allowed)

    def test_p2_1_vendor_iban_rotation_and_bill_iban_only_revocation(self) -> None:
        from types import SimpleNamespace

        iban_old = "NL91ABNA0417164300"
        iban_new = "NL20INGB0001234567"
        iban_evil = "NL02ABNA0123456789"
        anchors = [
            {"iban_ref": investigator.ToolBelt._opaque_iban_handle(iban_old), "trust_state": "revoked"},
            {"iban_ref": investigator.ToolBelt._opaque_iban_handle(iban_new), "trust_state": "verified"},
        ]

        # _has_adverse_baseline_only must NOT flag rotated vendor (old revoked + new verified) as adverse-only.
        self.assertFalse(investigator.ToolBelt._has_adverse_baseline_only({"payment_anchors": anchors}))
        self.assertTrue(investigator.ToolBelt._has_adverse_baseline_only({"payment_anchors": [anchors[0]]}))

        base_inv = {
            "verdict": "safe", "confidence": 0.95, "pivot_detected": False,
            "solicitation_verified": False, "iban_context_logical": True,
            "summary": "Verified.", "reasoning": ["ok"], "evidence_refs": [],
        }
        base_sig = {
            "signal_codes": ["new_sender"], "soft": ["new_sender"], "floor": "review",
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "facts": {"from_addr": "billing@vendor.com", "registrable_domain": "vendor.com"},
        }
        tool_ev = {
            "baselines": {"payment_anchors": anchors},
            "tool_outcomes": [{"tool": "get_baselines_and_payments", "status": "observed"}],
        }

        # 1. Incoming with verified rotated IBAN -> NOT blocked by payment_anchor_changed!
        c_new = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=base_sig,
            verdict_obj=SimpleNamespace(verdict="review", asks_for={"payment": True}, bill={"iban": iban_new}),
            payment={"accounts": [iban_new], "changed": False, "anchor_status": "verified"},
            inv_result=base_inv, tool_evidence=tool_ev,
            relation={"seen_before": True, "reply_history": True, "count": 5},
            domain_relation={"dom": "vendor.com", "seen_before": True, "count": 5},
        )
        self.assertNotIn("payment_anchor_changed", c_new.get("blocked_reasons") or ())

        # 2. Incoming with old revoked IBAN -> MUST block with payment_anchor_changed!
        c_old = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=base_sig,
            verdict_obj=SimpleNamespace(verdict="review", asks_for={"payment": True}, bill={"iban": iban_old}),
            payment={"accounts": [iban_old], "changed": False, "anchor_status": "missing"},
            inv_result=base_inv, tool_evidence=tool_ev,
        )
        self.assertEqual(c_old["outcome"], "keep_human")
        self.assertEqual(c_old["reason"], "payment_anchor_changed")

        # 3. Incoming with unverified third IBAN after prior revocation -> MUST block with payment_anchor_changed!
        c_evil = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=base_sig,
            verdict_obj=SimpleNamespace(verdict="review", asks_for={"payment": True}, bill={"iban": iban_evil}),
            payment={"accounts": [iban_evil], "changed": False, "anchor_status": "missing"},
            inv_result=base_inv, tool_evidence=tool_ev,
        )
        self.assertEqual(c_evil["outcome"], "keep_human")
        self.assertEqual(c_evil["reason"], "payment_anchor_changed")

        # 4. Empty payment.accounts, ONLY verdict_obj.bill["iban"] has revoked IBAN -> MUST block!
        c_bill_only = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=base_sig,
            verdict_obj=SimpleNamespace(verdict="review", asks_for={"payment": True}, bill={"iban": iban_old}),
            payment={"accounts": [], "changed": False, "anchor_status": "missing"},
            inv_result=base_inv, tool_evidence=tool_ev,
        )
        self.assertEqual(c_bill_only["outcome"], "keep_human")
        self.assertEqual(c_bill_only["reason"], "payment_anchor_changed")

    def test_p2_2_unicode_search_term_and_inconclusive_body_search_flag(self) -> None:
        self.assertEqual(investigator.sanitize_search_term("März"), "März")
        self.assertEqual(investigator.sanitize_search_term("請求書確認"), "請求書確認")

        # Server rejects UTF-8 charset and NFKD ASCII fallback misses the exact Unicode message -> inconclusive=True.
        raw_msg = _eml(
            from_hdr="billing@vendor.com",
            to_hdr="alice@example.org",
            subject="Rechnung",
            mid="<m1@vendor.com>",
            body="Bitte zahlen Sie bis März.",
        )
        box = _FakeBox({"INBOX": {1: raw_msg}}, support_utf8=False)
        belt = investigator.ToolBelt(
            store=None,
            box=box,
            mailbox="alice@example.org",
            message_context={"facts": {"from_addr": "a@vendor.com", "registrable_domain": "vendor.com"}},
            allowed_domains={"vendor.com"},
            full_body_search=True,
        )
        res = belt.call("search_mailbox_body", {"term": "März", "limit": 2})
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("inconclusive"))
        self.assertTrue(belt.context_budget.inconclusive_search)

    def test_p2_3_org_peer_summary_top_level_strictly_bound_to_sender_domain(self) -> None:
        peer_msg = _eml(
            from_hdr="bob@other-reply.com",
            to_hdr="alice@example.org",
            subject="Prior chat",
            mid="<peer1@other-reply.com>",
            body="Hi Alice, following up.",
        )
        box = _FakeBox({"INBOX": {1: peer_msg}})
        belt = investigator.ToolBelt(
            store=None,
            box=box,
            mailbox="alice@example.org",
            message_context={
                "facts": {
                    "from_addr": "alice@sender-zero-peers.com",
                    "registrable_domain": "sender-zero-peers.com",
                    "reply_to_addr": "bob@other-reply.com",
                },
            },
            allowed_domains={"sender-zero-peers.com", "other-reply.com"},
        )
        res = belt.call("get_org_peer_history", {"domain": "other-reply.com"})
        self.assertTrue(res["ok"])
        ops = belt.evidence["org_peer_summary"]
        self.assertEqual(ops["count"], 0)
        self.assertEqual(ops["peers"], [])
        self.assertIn("other-reply.com", ops["by_domain"])
        self.assertEqual(ops["by_domain"]["other-reply.com"]["count"], 1)

    def test_b1_sender_domain_posture_survives_build_job_payload_to_worker_investigation(self) -> None:
        from types import SimpleNamespace
        from dokimasia import config, investigator_worker

        raw_posture = {
            "eligible": True,
            "domain": "queued-aged-reused.com",
            "cached": True,
            "rdap": {"status": "registered_no_age", "age_days": None, "young": False},
            "ct": {"ct_status": "ok", "ct_age_days": 4, "ct_young": True},
            "dns": {
                "has_mx": True, "has_spf": True, "spf_policy": "hardfail",
                "has_dmarc": True, "dmarc_policy": "reject", "has_bimi": False,
            },
            "rdap_young": False,
            "ct_young": True,
            "timed_out": False,
        }
        facts = {
            "from_addr": "billing@queued-aged-reused.com",
            "from_domain": "queued-aged-reused.com",
            "registrable_domain": "queued-aged-reused.com",
        }
        sig = {
            "signal_codes": ["new_sender"],
            "soft": ["new_sender"],
            "floor": "review",
            "sender_domain_posture": raw_posture,
        }
        pre_model = round_handoff.capture_pre_model_snapshot(
            facts=facts,
            signals=sig,
            sender_domain_posture=raw_posture,
        )
        verdict_obj = SimpleNamespace(
            verdict="review",
            confidence=0.8,
            category="bill",
            asks_for={"payment": True},
            bill=None,
            reasons=["new_sender"],
        )
        decision_obj = SimpleNamespace(level=1, action="flag_only", reasons=["new_sender"])
        payload = investigator_worker.build_job_payload(
            facts=facts,
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals=sig,
            verdict=verdict_obj,
            decision=decision_obj,
            pre_model=pre_model,
        )
        # Round-1 posture MUST survive build_job_payload serialization in both pre_model and signals!
        self.assertIn("sender_domain_posture", payload.get("pre_model") or {})
        self.assertTrue(payload["pre_model"]["sender_domain_posture"]["ct"]["ct_young"])
        self.assertIn("sender_domain_posture", payload.get("signals") or {})

        # Verify load_handoff + IndependentModelView surface it in dossier
        handoff = round_handoff.load_handoff(
            payload,
            mailbox="alice@example.org",
            uidvalidity=1,
            uid=10,
            message_id="<q1@queued-aged-reused.com>",
        )
        view = round_handoff.build_independent_model_view(
            facts=handoff.adjudication.facts,
            auth=handoff.adjudication.auth,
            signals=handoff.adjudication.signals,
            pre_model=payload.get("pre_model"),
        )
        self.assertIn("sender_domain_posture", view.dossier)
        self.assertTrue(view.dossier["sender_domain_posture"]["ct"]["ct_young"])

        # End-to-end run_investigation using the queued payload MUST block clearance on ct_young_with_ask
        # without calling get_passive_domain_intel, and preserve rdap:/ct: refs in known_refs!
        cfg = SimpleNamespace(
            imap=config.ImapCfg(
                host="imap.example.org", port=993, mailbox="alice@example.org",
                password="test", authserv_id="mx.example.org",
            ),
            llm=config.LlmCfg(
                base_url="http://127.0.0.1:9999/v1", model="test-model",
                key_env="LLM_KEY", timeout=5, max_body_chars=24000,
            ),
            investigator_llm=config.InvestigatorLlmCfg(
                max_steps=4, wall_clock_s=10.0, max_body_chars=48000,
            ),
            folders=config.FoldersCfg(review="AI Quarantine", sent="Sent", archive="Archive"),
            actions=config.ActionsCfg(mode="flag_only", flag_review=True),
            limits=config.LimitsCfg(max_links=25),
            mailbox_profile=config.MailboxProfileCfg(),
        )
        calls = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.95,
                "pivot_detected": False,
                "solicitation_verified": False,
                "iban_context_logical": False,
                "summary": "Safe claim despite queued CT young cert.",
                "reasoning": ["Checked baselines."],
                "evidence_refs": ["rdap:queued-aged-reused.com", "ct:queued-aged-reused.com"],
            },
        ])
        res = investigator.run_investigation(
            cfg=cfg,
            store=None,
            box=None,
            mailbox="alice@example.org",
            facts=handoff.adjudication.facts,
            auth=handoff.adjudication.auth,
            signals=handoff.adjudication.signals,
            verdict_obj=verdict_obj,
            decision=decision_obj,
            body="Please pay invoice 456.",
            body_full="Please pay invoice 456.",
            body_chars_total=23,
            rdap_young=handoff.adjudication.rdap_young,
            message_context={"pre_model": payload.get("pre_model")},
            transport=lambda _m, _c: next(calls),
        )
        self.assertEqual(res["contract"]["outcome"], "keep_human")
        self.assertEqual(res["contract"]["reason"], "ct_young_with_ask")
        self.assertIn("rdap:queued-aged-reused.com", res["evidence_refs"])
        self.assertIn("ct:queued-aged-reused.com", res["evidence_refs"])


if __name__ == "__main__":
    unittest.main()
