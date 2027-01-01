"""Synthetic edge authentication cases shared by screening, review and learning."""
import unittest
from datetime import date
from email.message import EmailMessage

from dokimasia import (backfill, brand_candidates, classify, features, flag_investigation,
                       policy, review_feedback, signals)

EDGE = "mx.example.com"
FROM = "ops@example.org"
PASS = f"{EDGE}; dkim=pass; dmarc=pass header.from=example.org"


def message(*stamps, sender=FROM):
    msg = EmailMessage()
    msg["From"] = sender
    msg["Subject"] = "November newsletter"
    for stamp in stamps:
        msg["Authentication-Results"] = stamp
    msg.set_content("Newsletter")
    return msg


def verdict():
    return classify.Verdict(verdict="safe", confidence=0.95, category="newsletter",
                            shape_requests_complete=True, asks_for={k: False for k in signals.SHAPE_REQUESTS})


def profile(msg):
    return review_feedback.profile_for(msg, features.sender_facts(msg), {}, verdict(), {}, [], [], EDGE, 25)


class TrustedStampTest(unittest.TestCase):
    def test_diagnostics_are_finite_and_distinguish_absence_and_mismatch(self):
        for stamps, server, status, dkim, dmarc, aligned in (
            ([], EDGE, "absent", "none", "none", False),
            ([PASS], "", "unmatched", "none", "none", False),
            ([PASS], "mx.example", "unmatched", "none", "none", False),
            ([PASS], "MX.EXAMPLE.COM", "matched", "pass", "pass", False),
            ([f"{EDGE}; dkim=temperror; dmarc=permerror"], EDGE, "matched", "temperror", "permerror", False),
            ([f"{EDGE}; dkim=not_a_public_value; dmarc=fail"], EDGE, "matched", "other", "fail", False),
            ([f"{EDGE}; dkim=pass header.d=example.org; dmarc=none"], EDGE, "matched", "pass", "none", True),
        ):
            with self.subTest(stamps=stamps, server=server):
                msg = message(*stamps)
                auth = features.auth_summary(msg, server)
                original = auth.copy()
                self.assertEqual(features.auth_diagnostics(msg, server, auth),
                                 dict(auth_stamp=status, dkim_state=dkim, dmarc_state=dmarc, dkim_aligned=aligned))
                self.assertEqual(auth, original)
                self.assertEqual(set(auth), {"spf", "spf_aligned", "dkim", "dmarc", "dkim_aligned", "stamped", "authserv",
                                             "submitted_as", "local_submission", "local_mta_injected",
                                             "dkim_signed"})

    def test_first_exact_stamp_wins_even_with_foreign_prefix_and_lower_pass(self):
        msg = message(f"{EDGE}.other.example; dkim=pass", f"{EDGE.upper()}  ; spf=fail; dmarc=fail", PASS)
        auth = features.auth_summary(msg, EDGE)
        self.assertEqual((auth["spf"], auth["dkim"], auth["dmarc"]), ("fail", "none", "fail"))
        self.assertFalse(features.verified_single_from_dmarc_pass(msg, EDGE))
        self.assertIsNone(profile(msg))
        self.assertFalse(backfill._is_dmarc_pass(msg, authserv_id=EDGE))
        self.assertTrue(backfill.should_skip_inbound(msg, authserv_id=EDGE)[0])
        self.assertFalse(backfill._is_dmarc_pass(message(PASS)))
        self.assertTrue(backfill._is_dmarc_pass(message(PASS), authserv_id=EDGE))

    def test_folded_stamp_and_encoded_server(self):
        msg = features.parse_message(
            b"From: ops@example.org\r\nAuthentication-Results: =?us-ascii?q?mx.example.com?=; dkim=pass\r\n"
            b"Authentication-Results: mx.example.com\r\n\t; dmarc=pass\r\n\theader.from=example.org\r\n\r\n")
        auth = features.auth_summary(msg, EDGE)
        self.assertEqual((auth["dkim"], auth["dmarc"]), ("none", "pass"))

    def test_quoted_and_commented_results_do_not_count_in_feedback(self):
        for payload in ('"x; dkim=pass; dmarc=pass"@example.org', '(nested (; dkim=pass); dmarc=pass)',
                        '"unclosed; dkim=pass; dmarc=pass'):
            with self.subTest(payload=payload):
                msg = message(f"{EDGE}; spf=pass smtp.mailfrom={payload}")
                self.assertEqual(profile(msg)["auth"], ["pass", "none", "none"])
                self.assertFalse(features.verified_single_from_dmarc_pass(msg, EDGE))
        self.assertIsNone(profile(message(f"{PASS}; dkim=pass")))
        self.assertIsNone(profile(message(f"{PASS}; dmarc=fail")))
        self.assertEqual(features.auth_summary(message(f"{PASS}; dmarc=fail"), EDGE)["dmarc"], "fail")

    def test_misalignment_or_ambiguous_from_never_confers_a_pass(self):
        duplicate = features.parse_message(b"From: second@example.net\r\n" + message(PASS).as_bytes())
        for msg in (duplicate, message(PASS, sender=f"{FROM}, second@example.net"),
                    message(PASS, sender="ops@example.net"),
                    message(f"{EDGE}; dmarc=pass header.from=gmail.com", sender="ops@hotmail.com"),
                    message(f"{EDGE}; dmarc=pass header.from=a.github.io", sender="ops@b.github.io"),
                    message(f"{PASS} header.from=other.example"),
                    message(f'{EDGE}; dmarc=pass header.from="other.example"')):
            with self.subTest(sender=msg.get("From")):
                self.assertFalse(features.verified_single_from_dmarc_pass(msg, EDGE))
                self.assertNotEqual(features.auth_summary(msg, EDGE)["dmarc"], "pass")
                self.assertFalse(backfill._is_dmarc_pass(msg, authserv_id=EDGE))
        self.assertTrue(features.verified_single_from_dmarc_pass(message(PASS, sender="ops@sub.example.org"), EDGE))
        self.assertEqual(profile(message(PASS, sender="ops@example.net"))["auth"][2], "none")

    def test_self_mail_requires_single_sender_and_actual_submission_on_our_edge(self):
        real = f"{EDGE}; auth=pass smtp.auth={FROM}"
        for msg in (message(PASS), message(f"{EDGE}; auth=fail; smtp.auth={FROM}"),
                    message(f"{EDGE}; dmarc=pass (auth=pass smtp.auth={FROM})"),
                    message(f"{EDGE}; auth=pass smtp.auth=other@example.com smtp.auth={FROM}"),
                    message(f"{EDGE}; auth=pass smtp.auth={FROM}", sender=f"{FROM}, other@example.com"),
                    message(f"{EDGE}; none", real), message(f"other.example; auth=pass smtp.auth={FROM}")):
            msg["Received"] = "from internal ([10.1.2.3]) by mx.example.com"
            auth = features.auth_summary(msg, EDGE, "example.org")
            self.assertFalse(auth["local_submission"] or auth["local_mta_injected"])
            self.assertFalse(policy.bypass_reason((FROM,), FROM, auth))
        auth = features.auth_summary(message(real), EDGE, "example.org")
        self.assertTrue(auth["local_submission"])
        self.assertTrue(policy.bypass_reason((FROM,), FROM, auth))

    def test_brand_candidates_require_an_explicit_binding_in_the_first_trusted_stamp(self):
        domain = "example-billing.org"

        def eligible(*stamps):
            msg = message(*stamps, sender=f"Example <ops@{domain}>")
            return brand_candidates.eligible(
                msg, sets={"Example": ("primary.example",)}, authserv=EDGE, vt=[], require_vt=False,
                history_hits=4, relation={"in_n": 4, "first_seen": date(2026, 1, 1)}, mailbox="test@example.net")

        bound = f"dmarc=pass header.from={domain}"
        self.assertTrue(eligible(f"{EDGE}; {bound}"))
        self.assertFalse(eligible(f"{EDGE}; dmarc=pass"))
        self.assertFalse(eligible(f"{EDGE}; dmarc=fail", f"{EDGE}; {bound}"))
        self.assertFalse(eligible(f"{EDGE}; spf=pass (comment; {bound})"))

    def test_list_lowering_checks_signature_in_the_same_clean_stamp(self):
        def proof(*stamps):
            msg = message(*stamps)
            msg["List-Id"] = "<news.example.org>"
            msg["DKIM-Signature"] = "v=1; d=example.org; s=test; h=from:list-id; b=ABCDeFgh1234=="
            return flag_investigation.local(
                report={"first": {"level": 1, "bill": False}, "raises": [
                    {"before": "safe", "floor": "review", "hits": [flag_investigation.NEW_SHAPE]}]},
                msg=msg, facts=features.sender_facts(msg), sig={"auth": features.auth_summary(msg, EDGE),
                                                               "floor": "review"},
                verdict=verdict(), relation={"shapes_top": [("nieuwsbrief/marketing|a0l0|txt|in", 2)]},
                payment={}, vt=[], history=set(), links={"incomplete": False, "redirects": [],
                                                          "hosts": ["news.example.org"]},
                attachments=[], verify_floor=lambda: True, authserv=EDGE)

        props = "header.d=example.org header.b=ABCDeFgh"
        stamp = f"{EDGE}; dmarc=pass; dkim=pass {props}"
        self.assertTrue(proof(stamp))
        self.assertIsNone(proof(stamp, stamp))
        self.assertIsNone(proof(stamp.replace("ABCDeFgh", "abcdefgh")))
        self.assertIsNone(proof(f"{EDGE}; dmarc=pass; dkim=pass ({props})"))
        self.assertIsNone(proof(f'{EDGE}; dmarc=pass; dkim=pass reason="; dkim=pass {props}"'))

        # RFC 8601 quoted header.d and header.b (including '/' and '=' tspecials in base64)
        msg_slash = message(f'{EDGE}; dmarc=pass header.from="example.org"; '
                            'dkim=pass header.d="example.org" header.b="ABC/eF+h=="')
        msg_slash["List-Id"] = "<news.example.org>"
        msg_slash["DKIM-Signature"] = "v=1; d=example.org; s=test; h=from:list-id; b=ABC/eF+h==1234"
        self.assertTrue(flag_investigation.local(
            report={"first": {"level": 1, "bill": False}, "raises": [
                {"before": "safe", "floor": "review", "hits": [flag_investigation.NEW_SHAPE]}]},
            msg=msg_slash, facts=features.sender_facts(msg_slash),
            sig={"auth": features.auth_summary(msg_slash, EDGE), "floor": "review"},
            verdict=verdict(), relation={"shapes_top": [("nieuwsbrief/marketing|a0l0|txt|in", 2)]},
            payment={}, vt=[], history=set(), links={"incomplete": False, "redirects": [],
                                                      "hosts": ["news.example.org"]},
            attachments=[], verify_floor=lambda: True, authserv=EDGE))
        # Case sensitivity and smuggling inside reason= stay strictly enforced with quotes.
        self.assertIsNone(proof(f'{EDGE}; dmarc=pass; dkim=pass header.d="example.org" header.b="abcdefgh"'))
        self.assertIsNone(proof(f'{EDGE}; dmarc=pass; dkim=pass header.d= header.b="ABCDeFgh"'))
        self.assertIsNone(proof(
            f'{EDGE}; dmarc=pass; dkim=pass reason="; dkim=pass header.d=\\"example.org\\" header.b=\\"ABCDeFgh\\""'))

    def test_rfc8601_quoted_properties_strato_variants_and_method_versions(self):
        # Exact Strato format from issue #178
        strato_stamp = (
            'strato.com; dmarc=pass header.from="example.org"; '
            'dkim=pass header.d="example.org" header.s="s1"'
        )
        msg = message(strato_stamp)
        auth = features.auth_summary(msg, "strato.com")
        self.assertEqual((auth["dmarc"], auth["dkim"], auth["dkim_aligned"]), ("pass", "pass", True))
        self.assertTrue(features.verified_single_from_dmarc_pass(msg, "strato.com", require_header_from=True))
        self.assertTrue(backfill._is_dmarc_pass(msg, authserv_id="strato.com"))
        self.assertTrue(brand_candidates.eligible(
            message(
                'strato.com; dmarc=pass header.from="example-billing.org"; dkim=pass header.d="example-billing.org"',
                sender="Example <ops@example-billing.org>",
            ),
            sets={"Example": ("primary.example",)}, authserv="strato.com", vt=[], require_vt=False,
            history_hits=4, relation={"in_n": 4, "first_seen": date(2026, 1, 1)}, mailbox="test@example.net",
        ))

        # Quoted header.from (subdomain, full local@domain, trailing dot, comments, method/version, CFWS)
        for stamp, sender in (
            (f'{EDGE}; dmarc=pass header.from="example.org"', "ops@sub.example.org"),
            (f'{EDGE}; dmarc=pass header.from="ops@example.org"', FROM),
            (f'{EDGE}; dmarc=pass header.from="example.org."', FROM),
            (f'{EDGE}; dmarc/1=pass (p=REJECT sp=REJECT dis=NONE) header.from = "example.org"', FROM),
            (f'{EDGE}; dmarc=pass action=none header.from="example.org"', FROM),
            (f'{EDGE}; dkim/1=pass (2048-bit key) header.d="example.org" header.i="@example.org"; '
             'dmarc=pass header.from="example.org"', FROM),
        ):
            with self.subTest(stamp=stamp, sender=sender):
                m = message(stamp, sender=sender)
                self.assertTrue(features.verified_single_from_dmarc_pass(m, EDGE, require_header_from=True))

        # Quoted DKIM header.i without header.d and quoted dkim=fail header.d
        msg_i = message(f'{EDGE}; dkim=pass header.i="@example.org"; dmarc=none')
        self.assertTrue(features.auth_summary(msg_i, EDGE)["dkim_aligned"])
        msg_fail = message(
            f'{EDGE}; dkim=pass header.d="example.org"; dkim=fail header.d="paypal.com"; '
            'dmarc=pass header.from="example.org"'
        )
        edge_fail = features.trusted_auth_results(msg_fail, EDGE)
        self.assertEqual(edge_fail.dkim_fails, ("paypal.com",))
        self.assertTrue(edge_fail.dkim_aligned)
        self.assertEqual(edge_fail.dmarc, "pass")

        # Quoted smtp.auth (both auth=pass and standalone)
        for stamp in (
            f'{EDGE}; auth=pass smtp.auth="{FROM}"',
            f'{EDGE}; auth/1=pass (TLS) smtp.auth = "{FROM.upper()}"',
            f'{EDGE}; smtp.auth="{FROM}"',
        ):
            with self.subTest(smtp_auth_stamp=stamp):
                auth_sub = features.auth_summary(message(stamp), EDGE, "example.org")
                self.assertTrue(auth_sub["local_submission"])
                self.assertEqual(auth_sub["submitted_as"], FROM)
                self.assertTrue(policy.bypass_reason((FROM,), FROM, auth_sub))

    def test_strict_fail_closed_on_malformed_quoted_values_escapes_and_smuggling(self):
        # All malformed / escaped / whitespace / trailing-junk / unclosed / duplicate header.from fail closed.
        for stamp in (
            f'{EDGE}; dmarc=pass header.from=""',
            f'{EDGE}; dmarc=pass header.from=" example.org "',
            f'{EDGE}; dmarc=pass header.from="example.org\\t"',
            f'{EDGE}; dmarc=pass header.from="ex\\ample.org"',
            f'{EDGE}; dmarc=pass header.from="example.org"evil.com',
            f'{EDGE}; dmarc=pass header.from=example.org"evil.com"',
            f'{EDGE}; dmarc=pass header.from="example.org',
            f'{EDGE}; dmarc=pass header.from= (unclosed comment',
            f'{EDGE}; dmarc=pass header.from="@example.org"',
            f'{EDGE}; dmarc=pass header.from="a@b@example.org"',
            f'{EDGE}; dmarc=pass header.from="example.org" header.from="other.example"',
            f'{EDGE}; dmarc=pass header.from="example.org" header.from=other.example',
            f'{EDGE}; dmarc="pass" header.from="example.org"',
            f'{EDGE}; dmarc=pass header.from=example.org)evil.com',
            f'{EDGE}; dmarc=pass header.from="example.org")evil.com',
            f'{EDGE}; dmarc=pass)header.from=example.org',
            f'{EDGE}; dmarc=pass (unclosed; header.from=other.example; dmarc=fail',
            f'{EDGE}; dmarc=pass header.from="example.org" (unclosed',
            f'{EDGE}; dmarc=pass header.from="example.org\u200b"',
            f'{EDGE}; dmarc=pass header.from="example.org\x9b"',
        ):
            with self.subTest(bad_dmarc=stamp):
                msg = message(stamp)
                self.assertFalse(features.verified_single_from_dmarc_pass(msg, EDGE))
                self.assertNotEqual(features.auth_summary(msg, EDGE)["dmarc"], "pass")

        # Unanchored '=' without CFWS must not smuggle header.from for require_header_from=True.
        self.assertFalse(features.verified_single_from_dmarc_pass(
            message(f"{EDGE}; dmarc=pass reason=header.from=example.org"), EDGE, require_header_from=True
        ))

        # Escaped quotes, adjacent quotes, and stray quotes must never smuggle a new clause.
        for stamp in (
            f'{EDGE}; spf=pass smtp.mailfrom="x\\"; dmarc=pass"@evil.example',
            f'{EDGE}; spf=pass smtp.mailfrom="a""x; dmarc=pass"',
            f'{EDGE}; spf=pass smtp.mailfrom=foo"x; dmarc=pass"',
            f'{EDGE}; spf=pass "; dmarc=pass header.from=example.org"',
            f'{EDGE}; spf=pass smtp.mailfrom="x; dkim=pass header.d=\\"example.org\\""@evil.example',
        ):
            with self.subTest(smuggle=stamp):
                auth = features.auth_summary(message(stamp), EDGE)
                self.assertEqual((auth["spf"], auth["dkim"], auth["dmarc"]), ("pass", "none", "none"))
                self.assertFalse(auth["dkim_aligned"])

        # Malformed, non-CFWS-delimited, truncated, or duplicate DKIM properties fail closed.
        for stamp in (
            f'{EDGE}; dkim=pass header.d=" example.org "; dmarc=none',
            f'{EDGE}; dkim=pass header.d="ex\\ample.org"; dmarc=none',
            f'{EDGE}; dkim=pass header.d="example.org"junk; dmarc=none',
            f'{EDGE}; dkim=pass header.d="example.org" header.d="other.example"; dmarc=none',
            f'{EDGE}; dkim=pass header.d="example.org" header.i="@other.example"; dmarc=none',
            f'{EDGE}; dkim=pass smtp.mailfrom="x header.d=\\"example.org\\""; dmarc=none',
            f'{EDGE}; dkim=pass reason=header.d=example.org; dmarc=none',
            f'{EDGE}; dkim=pass smtp.mailfrom=x)header.d=example.org; dmarc=none',
            f'{EDGE}; dkim=pass "x")header.d=example.org; dmarc=none',
            f'{EDGE}; dkim=pass x.y.header.d=example.org; dmarc=none',
            f'{EDGE}; dkim=pass 123header.d=example.org; dmarc=none',
            f'{EDGE}; dkim=pass header.d="example.org" (unclosed',
        ):
            with self.subTest(bad_dkim=stamp):
                self.assertFalse(features.auth_summary(message(stamp), EDGE)["dkim_aligned"])

        for stamp in (
            f'{EDGE}; auth=pass smtp.auth=" {FROM} "',
            f'{EDGE}; auth=pass smtp.auth="ops\\@example.org"',
            f'{EDGE}; auth=pass smtp.auth="{FROM}"junk',
            f'{EDGE}; auth=pass smtp.auth="{FROM}" smtp.auth="other@example.org"',
            f'{EDGE}; smtp.auth="other@example.org" smtp.auth="{FROM}"',
            f'{EDGE}; smtp.auth="{FROM}',
            f'{EDGE}; auth=pass reason=smtp.auth={FROM}',
            f'{EDGE}; auth=pass reason=smtp.auth="{FROM}"',
            f'{EDGE}; auth=pass foo:smtp.auth={FROM}',
            f'{EDGE}; auth=pass smtp.auth="{FROM}" (unclosed smtp.auth=other@example.org',
        ):
            with self.subTest(bad_smtp_auth=stamp):
                auth = features.auth_summary(message(stamp), EDGE, "example.org")
                self.assertFalse(auth["local_submission"])
                self.assertEqual(auth["submitted_as"], "")

        # Raw non-ASCII wire bytes (surrogateescape) must never leak into submitted_as.
        raw_surrogate = (
            f"From: {FROM}\r\n"
            f'Authentication-Results: {EDGE}; auth=pass smtp.auth="{FROM}'.encode("ascii")
            + b'\xe2\x80\x8b"\r\n\r\nBody\r\n'
        )
        auth_surrogate = features.auth_summary(features.parse_message(raw_surrogate), EDGE, "example.org")
        self.assertEqual(auth_surrogate["submitted_as"], "")
        self.assertFalse(auth_surrogate["local_submission"])

        # Adjacent empty quotes (RecursionError DoS attempt) must parse iteratively without crashing.
        many_quotes = '""' * 2000
        dos_header = f"{EDGE}; spf=pass smtp.mailfrom={many_quotes}; dmarc=pass header.from=\"example.org\""
        self.assertEqual(features.parse_ar_clauses(dos_header.split(";", 1)[1])[1].values("header.from"),
                         ("example.org",))
        self.assertEqual(features._split_ar_body(f"{many_quotes}; dmarc=fail"), " dmarc=fail")
        auth_dos = features.auth_summary(message(dos_header), EDGE)
        self.assertEqual((auth_dos["spf"], auth_dos["dmarc"]), ("pass", "pass"))

    def test_strato_quoted_newsletter_click_tracking_matches_unquoted_parity(self):
        """Reproduce #178: Strato-quoted DMARC/DKIM must not trigger a hard link-mismatch hit on click tracking."""
        def run_newsletter(stamp: str) -> dict:
            msg = EmailMessage()
            msg["From"] = "News <news@example.net>"
            msg["To"] = "user@example.com"
            msg["Subject"] = "Weekly update"
            msg["List-Unsubscribe"] = "<https://example.net/unsub>"
            msg["Authentication-Results"] = stamp
            msg.set_content("Read more at https://example.net/")
            msg.add_alternative(
                '<a href="https://click.sendgrid.net/ls/click?token=abc">https://example.net/</a>',
                subtype="html",
            )
            return signals.rule_signals(msg, authserv="strato.com", own_domain="example.com", use_rspamd=False)

        unquoted = run_newsletter(
            "strato.com; dmarc=pass header.from=example.net; dkim=pass header.d=example.net header.s=s1"
        )
        quoted = run_newsletter(
            'strato.com; dmarc=pass header.from="example.net"; dkim=pass header.d="example.net" header.s="s1"'
        )
        self.assertEqual(quoted["auth"]["dmarc"], "pass")
        self.assertTrue(quoted["auth"]["dkim_aligned"])
        self.assertEqual(quoted["floor"], unquoted["floor"])
        self.assertEqual(quoted["hard"], unquoted["hard"])
        self.assertFalse(quoted["hard"])
        self.assertEqual(quoted["floor"], "safe")
