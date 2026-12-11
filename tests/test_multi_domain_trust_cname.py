"""Unit tests for Workstreams A, B, C, and D:
- A1: Accurate hard_veto / protected_contact vs profile_missing receipt reasons
- A2: Investigator prompt queryable_domains rename & non-allowlist instruction
- B:  Scoped sender_domain -> exact href_host approval (Layer 1)
- C:  Nederlandse Loterij NL brand pack + scoped sister-domain approval (Layer 2)
- D:  Passive RFC 1035 CNAME lookup strictly as informational context (Layer 3)
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.message import EmailMessage
import json
import struct
import unittest

from dokimasia import (
    brand_domains,
    classify,
    decision_explanation,
    decision_pages,
    decisions,
    i18n,
    integrity,
    investigator,
    main as main_mod,
    passive_intel,
    policy,
    review_feedback,
    signals,
)
from dokimasia.i18n.localize import localize_signal_text
from dokimasia.store import discover_migrations


def _make_html_mail(
    *,
    sender: str,
    display: str = "",
    subject: str = "Newsletter",
    html: str,
    dmarc: str = "pass",
    spf: str = "pass",
    dkim: str = "pass",
    reply_to: str = "",
    authserv: str = "mail.example.com",
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"{display} <{sender}>" if display else sender
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    msg["Message-ID"] = "<test-msg-1@example.test>"
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Authentication-Results"] = (
        f"{authserv}; spf={spf}; dkim={dkim}; dmarc={dmarc}"
    )
    msg.set_content("Plain text body")
    msg.add_alternative(html, subtype="html")
    return msg


def _sample_profile(*, veto: bool = False, isolated: bool = True) -> dict:
    return {
        "version": review_feedback.VERSION,
        "pattern_key": "a" * 64,
        "isolated": isolated,
        "shape": "newsletter/marketing|a0l1|txt|in",
        "coarse": "v1:a0:l1:r0",
        "reply": "",
        "auth": ["pass", "pass", "pass"],
        "links": [],
        "attachment": False,
        "payment": False,
        "asks": [],
        "model": "safe",
        "category": "newsletter",
        "codes": ["link-text:hard"] if veto else [],
        "veto": veto,
    }


def _build_cname_response_packet(txid: int, qname: str, target: str, *, use_pointer: bool = False) -> bytes:
    """Construct a valid RFC 1035 DNS CNAME response packet (optionally with compression pointer)."""
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q_wire = passive_intel._encode_dns_name(qname)
    question = q_wire + struct.pack("!HH", 5, 1)
    # Answer name points to offset 12 (start of question QNAME)
    ans_name = struct.pack("!H", 0xC000 | 12)
    if use_pointer:
        # Encode target as `<first_label>` + pointer to a suffix inside qname or itself
        first, _, rest = target.partition(".")
        q_rest_offset = 12 + 1 + len(qname.split(".")[0])
        if qname.endswith("." + rest):
            rdata = bytes([len(first)]) + first.encode("ascii") + struct.pack("!H", 0xC000 | q_rest_offset)
        else:
            rdata = passive_intel._encode_dns_name(target)
    else:
        rdata = passive_intel._encode_dns_name(target)
    ans_hdr = struct.pack("!HHIH", 5, 1, 300, len(rdata))
    return header + question + ans_name + ans_hdr + rdata


class WorkstreamAReceiptAndInvestigatorTests(unittest.TestCase):
    def test_a1_profile_choices_reports_hard_veto_and_never_enables_learning(self):
        d = {
            "id": 160,
            "mailbox": "user@example.com",
            "sender": "klantenservice@email.staatsloterij.nl",
            "answer_contract": review_feedback.REVIEW_V3,
            "profile_source": {
                "alias_current": True,
                "quality": "vergelijkbaar",
                "veto": "hard_or_covered_signal",
                "dossier": {"hard": True, "protected": False},
            },
        }
        src = {"protected": False, "profile": _sample_profile(veto=True, isolated=False)}
        with i18n.use_language("en"):
            choices = decisions._profile_choices(d, src, eligible=False, v3=True, bound=True)
        for key in ("review_valid", "review_spam"):
            self.assertEqual(choices[key]["outcome"], "not_eligible")
            self.assertEqual(choices[key]["reason"], "hard_veto")
            self.assertIn("hard warning signal", choices[key]["text"])
            self.assertNotIn("not captured reliably enough", choices[key]["text"])

    def test_a1_profile_choices_reports_protected_contact(self):
        d = {
            "id": 161,
            "mailbox": "user@example.com",
            "sender": "vip@example.org",
            "answer_contract": review_feedback.REVIEW_V3,
            "profile_source": {
                "alias_current": True,
                "quality": "vergelijkbaar",
                "veto": "protected_contact",
                "dossier": {"hard": False, "protected": True},
            },
        }
        src = {"protected": True, "profile": _sample_profile(veto=False, isolated=True)}
        with i18n.use_language("en"):
            choices = decisions._profile_choices(d, src, eligible=False, v3=True, bound=True)
        self.assertEqual(choices["review_valid"]["outcome"], "not_eligible")
        self.assertEqual(choices["review_valid"]["reason"], "protected_contact")
        self.assertEqual(choices["review_spam"]["outcome"], "not_eligible")
        self.assertEqual(choices["review_spam"]["reason"], "protected_contact")

    def test_a1_genuinely_missing_or_corrupt_profile_still_reports_profile_missing(self):
        d = {
            "id": 162,
            "mailbox": "user@example.com",
            "sender": "sender@example.org",
            "answer_contract": review_feedback.REVIEW_V3,
            "profile_source": {
                "alias_current": True,
                "quality": "partieel",
                "veto": "hard_or_covered_signal",
                "dossier": {"hard": True, "protected": False},
            },
        }
        for bad_src in (None, {"protected": False, "profile": None}, {"protected": False, "profile": {"version": True}}):
            choices = decisions._profile_choices(d, bad_src, eligible=False, v3=True, bound=True)
            self.assertEqual(choices["review_valid"]["outcome"], "not_eligible")
            self.assertEqual(choices["review_valid"]["reason"], "profile_missing")

    def test_a1_ineligible_non_veto_profile_never_learns(self):
        d = {
            "id": 163,
            "mailbox": "user@example.com",
            "sender": "sender@example.org",
            "answer_contract": review_feedback.REVIEW_V3,
            "profile_source": {
                "alias_current": False,
                "quality": "partieel",
                "veto": None,
                "dossier": {"hard": False, "protected": False},
            },
        }
        src = {"protected": False, "profile": _sample_profile(veto=False, isolated=True)}
        choices = decisions._profile_choices(d, src, eligible=False, v3=True, bound=False)
        self.assertEqual(choices["review_valid"]["outcome"], "not_eligible")
        self.assertEqual(choices["review_spam"]["outcome"], "not_eligible")

    def test_a2_investigator_prompt_uses_queryable_domains_and_warns_not_allowlist(self):
        sys_prompt = investigator.build_investigator_system_prompt(nonce="abc123")
        self.assertIn("queryable_domains", sys_prompt)
        self.assertIn("NOT a trust list or allowlist", sys_prompt)
        self.assertIn("link_host_cname_context", sys_prompt)
        self.assertNotIn("<optional-allowed-domain>", sys_prompt)

        verdict = classify.Verdict(verdict="safe", confidence=0.8, category="newsletter")
        decision = policy.Decision(level=2, action="flag_only")
        sig = {
            "floor": "suspicious",
            "hard": True,
            "signal_codes": ["link_text_mismatch"],
            "hits": ["linktekst www.staatsloterij.nl wijst naar clicks.nederlandseloterij.nl"],
            "link_host_enrichment": [{
                "host": "clicks.nederlandseloterij.nl",
                "status": "ok",
                "chain": ["eu.spgo.io"],
                "terminal_host": "eu.spgo.io",
                "terminal_domain": "spgo.io",
                "esp_tracker": True,
                "esp_name": "SparkPost",
            }],
        }
        prompt = investigator.build_investigator_initial_prompt(
            nonce="abc123",
            facts={"from_addr": "a@email.staatsloterij.nl", "from_domain": "email.staatsloterij.nl", "registrable_domain": "staatsloterij.nl"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals=sig,
            verdict_obj=verdict,
            decision=decision,
            body="Hello",
            allowed_domains={"staatsloterij.nl", "nederlandseloterij.nl"},
        )
        self.assertIn('"queryable_domains"', prompt)
        self.assertNotIn('"allowed_domains"', prompt)
        self.assertIn('"link_host_cname_context"', prompt)
        self.assertIn('"cannot_override_hard_floor": true', prompt)


class WorkstreamBTrustedLinkHostsTests(unittest.TestCase):
    def _newsletter(self, *, href: str, anchor: str = "www.acme-news.org", dmarc: str = "pass", extra_links: str = "") -> EmailMessage:
        html = f'<html><body><a href="{href}">{anchor}</a>{extra_links}</body></html>'
        return _make_html_mail(
            sender="news@mail.acme-news.org",
            display="Acme News",
            html=html,
            dmarc=dmarc,
        )

    def test_approved_exact_link_host_exempts_when_dmarc_pass_and_own_anchor(self):
        msg = self._newsletter(
            href="https://clicks.parent-org.com/trk?id=42",
            anchor="www.acme-news.org",
            dmarc="pass",
        )
        sig_before = signals.rule_signals(msg)
        self.assertEqual(sig_before["floor"], "suspicious")
        self.assertTrue(sig_before["hard"])
        self.assertIn("link_text_mismatch", sig_before["signal_codes"])
        self.assertEqual(
            sig_before.get("link_host_candidates"),
            [{
                "sender_domain": "acme-news.org",
                "href_host": "clicks.parent-org.com",
                "anchor_domain": "acme-news.org",
                "href_domain": "parent-org.com",
            }],
        )

        sig_after = signals.rule_signals(
            msg,
            trusted_link_hosts={("acme-news.org", "clicks.parent-org.com")},
        )
        self.assertEqual(sig_after["floor"], "safe")
        self.assertFalse(sig_after["hard"])
        self.assertNotIn("link_text_mismatch", sig_after["signal_codes"])
        self.assertIn(
            "linktekst www.acme-news.org loopt via goedgekeurde linkhost clicks.parent-org.com (normaal)",
            sig_after["hits"],
        )

    def test_negative_security_gates_dmarc_fail_foreign_anchor_unwrapped_subdomain(self):
        approved = {("acme-news.org", "clicks.parent-org.com")}

        # 1. DMARC != pass -> STILL hard, NO candidate
        m_dmarc = self._newsletter(href="https://clicks.parent-org.com/x", dmarc="fail")
        s_dmarc = signals.rule_signals(m_dmarc, trusted_link_hosts=approved)
        self.assertEqual(s_dmarc["floor"], "suspicious")
        self.assertTrue(s_dmarc["hard"])
        self.assertNotIn("link_host_candidates", s_dmarc)

        # 2. Foreign brand / anchor_dom != sender_dom -> STILL hard, NO candidate
        m_foreign = self._newsletter(
            href="https://clicks.parent-org.com/x",
            anchor="www.ing.nl",
            dmarc="pass",
        )
        s_foreign = signals.rule_signals(
            m_foreign,
            brands=tuple(brand_domains.VERIFIED),
            brand_domains=brand_domains.VERIFIED,
            trusted_link_hosts=approved,
        )
        self.assertEqual(s_foreign["floor"], "suspicious")
        self.assertTrue(s_foreign["hard"])
        self.assertNotIn("link_host_candidates", s_foreign)

        # 3. unwrapped_destinations exposes foreign target -> STILL hard even when approved!
        m_unwrap = self._newsletter(
            href="https://clicks.parent-org.com/redirect?url=https%3A%2F%2Fevil-phish.org%2Flogin",
            anchor="www.acme-news.org",
            dmarc="pass",
        )
        s_unwrap = signals.rule_signals(m_unwrap, trusted_link_hosts=approved)
        self.assertEqual(s_unwrap["floor"], "suspicious")
        self.assertTrue(s_unwrap["hard"])
        self.assertNotIn("link_host_candidates", s_unwrap)

        # 4. Different subdomain on same parent -> STILL hard (exact host scope!)
        m_sub = self._newsletter(href="https://other.parent-org.com/x", dmarc="pass")
        s_sub = signals.rule_signals(m_sub, trusted_link_hosts=approved)
        self.assertEqual(s_sub["floor"], "suspicious")
        self.assertTrue(s_sub["hard"])

    def test_negative_candidate_blocked_on_shortener_punycode_vt_openphish_multi_mismatch(self):
        # Shortener
        m_short = self._newsletter(href="https://bit.ly/abc123")
        self.assertNotIn("link_host_candidates", signals.rule_signals(m_short))

        # Punycode
        m_puny = self._newsletter(href="https://xn--parent-org-7za.com/x")
        self.assertNotIn("link_host_candidates", signals.rule_signals(m_puny))

        # Private/non-public TLD (.local / .internal / .example)
        m_priv = self._newsletter(href="https://clicks.printer.local/x")
        self.assertNotIn("link_host_candidates", signals.rule_signals(m_priv))

        # VT malicious/suspicious
        m_clean = self._newsletter(href="https://clicks.parent-org.com/x")
        s_vt = signals.rule_signals(
            m_clean,
            virustotal=[{"host": "clicks.parent-org.com", "status": "ok", "malicious": 1, "suspicious": 0, "total": 90}],
        )
        self.assertNotIn("link_host_candidates", s_vt)

        # OpenPhish
        s_op = signals.rule_signals(
            m_clean,
            public_intel={"openphish_hosts": [{"host": "clicks.parent-org.com", "multi_tenant": False}]},
        )
        self.assertNotIn("link_host_candidates", s_op)

        # Fail-closed multi-mismatch: 1 eligible + 1 second mismatch suppresses candidate
        m_multi = self._newsletter(
            href="https://clicks.parent-org.com/x",
            extra_links=' <a href="https://other.tracker.net/y">www.acme-news.org</a>',
        )
        self.assertNotIn("link_host_candidates", signals.rule_signals(m_multi))

        # Repeated identical (sender_domain, href_host) links STILL yield 1 unambiguous candidate
        m_dup = self._newsletter(
            href="https://clicks.parent-org.com/a",
            extra_links=' <a href="https://clicks.parent-org.com/b">www.acme-news.org</a>',
        )
        self.assertEqual(len(signals.rule_signals(m_dup).get("link_host_candidates") or []), 1)

        # Freemail sender (even with DMARC=pass) -> NEVER candidate and NEVER exempted
        m_freemail = _make_html_mail(
            sender="attacker@gmail.com",
            html='<a href="https://clicks.evil-phish.org/x">www.gmail.com</a>',
            dmarc="pass",
        )
        s_free = signals.rule_signals(m_freemail, trusted_link_hosts={("gmail.com", "clicks.evil-phish.org")})
        self.assertEqual(s_free["floor"], "suspicious")
        self.assertTrue(s_free["hard"])
        self.assertNotIn("link_host_candidates", s_free)

        # Shared multi-tenant sender domain -> NEVER candidate and NEVER exempted
        m_shared = _make_html_mail(
            sender="user@sendgrid.net",
            html='<a href="https://clicks.evil-phish.org/x">www.sendgrid.net</a>',
            dmarc="pass",
        )
        s_shared = signals.rule_signals(m_shared, trusted_link_hosts={("sendgrid.net", "clicks.evil-phish.org")})
        self.assertEqual(s_shared["floor"], "suspicious")
        self.assertTrue(s_shared["hard"])
        self.assertNotIn("link_host_candidates", s_shared)


class WorkstreamCBrandPackAndSisterDomainsTests(unittest.TestCase):
    def test_nederlandse_loterij_brand_pack_covers_staatsloterij_and_miljoenenspel(self):
        packs = brand_domains.load_brand_packs(("global", "nl"))
        self.assertIn("Nederlandse Loterij", packs)
        for dom in ("nederlandseloterij.nl", "staatsloterij.nl", "miljoenenspel.nl", "eurojackpot.nl", "lotto.nl", "toto.nl"):
            self.assertIn(dom, packs["Nederlandse Loterij"])
            self.assertIn(dom, brand_domains.VERIFIED["Nederlandse Loterij"])

        for sender, anchor in (
            ("klantenservice@email.staatsloterij.nl", "www.staatsloterij.nl"),
            ("nieuws@email.miljoenenspel.nl", "www.miljoenenspel.nl"),
        ):
            msg = _make_html_mail(
                sender=sender,
                display="Staatsloterij | Nederlandse Loterij",
                reply_to="contact@nederlandseloterij.nl",
                html=f'<a href="https://clicks.nederlandseloterij.nl/f/a/xyz">{anchor}</a>',
                dmarc="pass",
            )
            sig = signals.rule_signals(msg, brands=tuple(packs), brand_domains=packs)
            self.assertEqual(sig["floor"], "safe")
            self.assertFalse(sig["hard"])
            self.assertNotIn("link_text_mismatch", sig["signal_codes"])

            msg_fail = _make_html_mail(
                sender=sender,
                display="Staatsloterij | Nederlandse Loterij",
                html=f'<a href="https://clicks.nederlandseloterij.nl/f/a/xyz">{anchor}</a>',
                dmarc="fail",
            )
            sig_fail = signals.rule_signals(msg_fail, brands=tuple(packs), brand_domains=packs)
            self.assertEqual(sig_fail["floor"], "suspicious")
            self.assertTrue(sig_fail["hard"])

    def test_sister_domain_lookalike_candidate_and_symmetric_exemption(self):
        verified_before = dict(brand_domains.VERIFIED)
        msg = _make_html_mail(
            sender="burstyourbubble@groundnews.email",
            display="Ground News",
            html='<a href="https://clicks.ground-news.com/story">www.groundnews.email</a>',
            dmarc="pass",
        )
        id_ctx = {
            "personal_vendor_domains": ["ground-news.com"],
            "display_name_collisions": [{"registrable_domain": "ground-news.com", "addr": "hello@ground-news.com"}],
            "maturity_tier": "cold",
        }
        sig_unapproved = signals.rule_signals(msg, identity_ctx=id_ctx)
        self.assertEqual(sig_unapproved["floor"], "suspicious")
        self.assertTrue(sig_unapproved["hard"])
        self.assertIn("personal_domain_lookalike", sig_unapproved["signal_codes"])
        self.assertIn("personal_display_impersonation", sig_unapproved["signal_codes"])
        self.assertEqual(
            sig_unapproved.get("sister_domain_candidates"),
            [{"sender_domain": "groundnews.email", "related_domain": "ground-news.com"}],
        )

        # Approved sister domain (with DMARC=pass) exempts lookalike, display impersonation, AND link mismatch
        approved = {("groundnews.email", "ground-news.com")}
        sig_ok = signals.rule_signals(msg, identity_ctx=id_ctx, trusted_sister_domains=approved)
        self.assertNotIn("personal_domain_lookalike", sig_ok["signal_codes"])
        self.assertNotIn("personal_display_impersonation", sig_ok["signal_codes"])
        self.assertNotIn("link_text_mismatch", sig_ok["signal_codes"])
        self.assertFalse(sig_ok["hard"])

        # Approved sister domain must NOT mask a second unrelated lookalike vendor domain
        sig_second = signals.rule_signals(
            msg,
            identity_ctx={
                "personal_vendor_domains": ["ground-news.com", "groundnews.com"],
                "maturity_tier": "cold",
            },
            trusted_sister_domains=approved,
        )
        self.assertIn("personal_domain_lookalike", sig_second["signal_codes"])

        # Symmetric reverse direction: ground-news.com compared against groundnews.email
        msg_rev = _make_html_mail(
            sender="hello@ground-news.com",
            display="Ground News",
            html="<p>Update</p>",
            dmarc="pass",
        )
        sig_rev = signals.rule_signals(
            msg_rev,
            identity_ctx={"personal_vendor_domains": ["groundnews.email"], "maturity_tier": "cold"},
            trusted_sister_domains=approved,
        )
        self.assertNotIn("personal_domain_lookalike", sig_rev["signal_codes"])

        # Without DMARC=pass -> STILL hard and NO candidate offered
        msg_bad_dmarc = _make_html_mail(
            sender="burstyourbubble@groundnews.email",
            display="Ground News",
            html="<p>Hi</p>",
            dmarc="fail",
        )
        sig_bad = signals.rule_signals(
            msg_bad_dmarc,
            identity_ctx={"personal_vendor_domains": ["ground-news.com"], "maturity_tier": "cold"},
            trusted_sister_domains=approved,
        )
        self.assertIn("personal_domain_lookalike", sig_bad["signal_codes"])
        self.assertTrue(sig_bad["hard"])
        self.assertNotIn("sister_domain_candidates", sig_bad)

        # Curated brand lookalike is NEVER offered as sister candidate and NEVER exempted
        msg_brand_lk = _make_html_mail(sender="alert@ing-nl.com", html="<p>Hi</p>", dmarc="pass")
        sig_blk = signals.rule_signals(
            msg_brand_lk,
            brands=tuple(brand_domains.VERIFIED),
            brand_domains=brand_domains.VERIFIED,
            identity_ctx={"personal_vendor_domains": ["ing.nl"], "maturity_tier": "cold"},
            trusted_sister_domains={("ing-nl.com", "ing.nl")},
        )
        self.assertIn("lookalike_domain", sig_blk["signal_codes"])
        self.assertNotIn("sister_domain_candidates", sig_blk)
        # Global VERIFIED pack was never mutated
        self.assertEqual(brand_domains.VERIFIED, verified_before)


class WorkstreamDPassiveCnameTests(unittest.TestCase):
    def test_rfc1035_cname_parsing_with_pointer_compression(self):
        pkt = _build_cname_response_packet(0x4242, "clicks.acme.org", "eu.spgo.io", use_pointer=False)
        self.assertEqual(passive_intel._parse_dns_response(pkt, 0x4242, 5), ["eu.spgo.io"])

        pkt_ptr = _build_cname_response_packet(0x4343, "clicks.acme.org", "track.acme.org", use_pointer=True)
        self.assertEqual(passive_intel._parse_dns_response(pkt_ptr, 0x4343, 5), ["track.acme.org"])

    def test_lookup_cname_chain_multihop_cycle_timeout_and_private_host_rejection(self):
        # Multi-hop ESP tracker chain
        dns_map = {
            "clicks.nederlandseloterij.nl": ["mid.trk.net"],
            "mid.trk.net": ["eu.spgo.io"],
            "eu.spgo.io": [],
        }
        res = passive_intel.lookup_cname_chain(
            "clicks.nederlandseloterij.nl",
            dns_query=lambda name, qt: dns_map.get(name, []),
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["chain"], ["mid.trk.net", "eu.spgo.io"])
        self.assertEqual(res["terminal_host"], "eu.spgo.io")
        self.assertEqual(res["terminal_domain"], "spgo.io")
        self.assertTrue(res["esp_tracker"])
        self.assertEqual(res["esp_name"], "SparkPost")

        # Cycle protection
        cyc = {"a.example.org": ["b.example.org"], "b.example.org": ["a.example.org"]}
        res_cyc = passive_intel.lookup_cname_chain(
            "a.example.org",
            max_hops=5,
            dns_query=lambda name, qt: cyc.get(name, []),
        )
        self.assertEqual(res_cyc["chain"], ["b.example.org"])

        # Timeout / fail-open
        res_to = passive_intel.lookup_cname_chain("clicks.example.org", dns_query=lambda name, qt: None)
        self.assertEqual(res_to["status"], "unavailable")
        self.assertEqual(res_to["chain"], [])

        # Private / IP / LAN hosts strictly rejected without calling DNS
        called = []
        for bad in ("127.0.0.1", "10.0.0.1", "::1", "localhost", "printer.local", "intranet.internal", "bad host"):
            r_bad = passive_intel.lookup_cname_chain(bad, dns_query=lambda n, q: called.append(n) or ["eu.spgo.io"])
            self.assertEqual(r_bad["status"], "unavailable")
        self.assertEqual(called, [])

        # Hop 2+ private / LAN / IP targets returned by a malicious public host MUST NEVER be queried or cached
        for evil_target in ("127.0.0.1", "169.254.169.254", "printer.local", "db.internal", "router.lan"):
            hop_queries: list[str] = []

            def _malicious_dns(name: str, qt: str, target=evil_target):
                hop_queries.append(name)
                if name == "clicks.attacker.org":
                    return [target]
                return ["should-never-run.example.org"]

            r_evil = passive_intel.lookup_cname_chain("clicks.attacker.org", dns_query=_malicious_dns)
            self.assertEqual(hop_queries, ["clicks.attacker.org"])
            self.assertEqual(r_evil["chain"], [])
            self.assertEqual(r_evil["terminal_host"], "")
            self.assertEqual(r_evil["status"], "none")

    def test_anti_bypass_attacker_cname_to_esp_still_fires_hard_link_text_mismatch(self):
        msg = _make_html_mail(
            sender="billing@victim-shop.org",
            reply_to="support@attacker-shop.net",
            html='<a href="https://clicks.attacker-shop.net/p">www.victim-shop.org</a>',
            dmarc="pass",
        )
        sig = signals.rule_signals(msg)
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertIn("link_text_mismatch", sig["signal_codes"])

        enr = main_mod.enrich_link_host_context(
            sig,
            facts=sig["facts"],
            vt=[{"host": "clicks.attacker-shop.net", "status": "ok", "malicious": 0, "total": 92}],
            known={"heard_from": 0},
            cname_lookup=lambda h: {
                "host": h,
                "status": "ok",
                "chain": ["eu.spgo.io"],
                "terminal_host": "eu.spgo.io",
                "terminal_domain": "spgo.io",
                "esp_tracker": True,
                "esp_name": "SparkPost",
            },
        )
        # Hard floor & hard flag remain completely untouched!
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertEqual(len(enr), 1)
        self.assertEqual(enr[0]["esp_name"], "SparkPost")
        self.assertTrue(enr[0]["matches_reply_to"])
        self.assertEqual(enr[0]["vt_summary"], "0/92")

        # Explanation & quick-scan tile render strictly as context only
        ev = {
            "hits": sig["hits"],
            "raises": sig["raises"],
            "display_risk": {"auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}},
            "link_host_enrichment": enr,
        }
        with i18n.use_language("en"):
            _, ctx, _ = decision_explanation.explain(ev)
            self.assertTrue(any("DNS info (context only)" in line and "SparkPost tracker" in line for line in ctx))
            html = decision_pages._measured_summary({"evidence": ev})
            self.assertIn("DNS info (context only)", html)
            self.assertIn("Context only", html)
            self.assertIn("eu.spgo.io", html)


class I18nAndIntegrityParityTests(unittest.TestCase):
    def test_all_new_i18n_keys_present_across_en_nl_de_and_integrity_synced(self):
        required_keys = (
            "review.link_host.label",
            "review.link_host.text",
            "review.sister_domain.label",
            "review.sister_domain.text",
            "portal.learning.link_hosts_heading",
            "portal.learning.link_hosts_note",
            "portal.learning.link_hosts_empty",
            "portal.learning.sister_domains_heading",
            "portal.learning.sister_domains_note",
            "portal.learning.sister_domains_empty",
            "portal.learning.col.sender_domain",
            "portal.learning.col.href_host",
            "portal.learning.col.related_domain",
            "portal.learning.col.action",
            "portal.learning.revoke_btn",
            "portal.measured.link_host_dns_label",
            "portal.measured.context_only_badge",
        )
        for lang in ("en", "nl", "de"):
            cat = i18n.catalog(lang)
            for key in required_keys:
                self.assertIn(key, cat, f"missing {key} in {lang}")
                self.assertTrue(cat[key].strip(), f"empty {key} in {lang}")

        self.assertIn(
            "approved link host",
            localize_signal_text("linktekst www.a.nl loopt via goedgekeurde linkhost clicks.b.nl (normaal)", "en"),
        )
        self.assertIn(
            "Schwesterdomain",
            localize_signal_text("linktekst www.a.nl loopt via zusterdomein clicks.b.nl (normaal)", "de"),
        )

        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertEqual(migs[3], "003-multi-domain-trust-and-cname.sql")
        self.assertIn("deploy/sql/003-multi-domain-trust-and-cname.sql", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("deploy/sql/003-multi-domain-trust-and-cname.sql", integrity.COMPONENTS["cards"]["files"])
        self.assertIn("scripts/manage_trusted_domains.py", integrity.NONRUNTIME)


if __name__ == "__main__":
    unittest.main()
