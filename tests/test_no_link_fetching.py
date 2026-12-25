"""Hard rule, as a test: dokimasia never opens a link it is inspecting.

Robin's constraint (2026-11-02): "never follow or open ANY links in the mails that we're
checking. Only do external source lookups for those, never visit links or even domains
directly."

A rule that lives only in a prompt or a README erodes the first time someone adds a
convenience. These tests make the erosion fail loudly:

1. Only classify.py may speak HTTP, and only to the configured endpoint.
2. Parsing and scoring a phishing mail must perform zero network I/O — proven by making
   every outbound call raise.
"""
import pathlib
import unittest
from unittest import mock

from dokimasia import classify, features, policy, signals

FIX = pathlib.Path(__file__).parent / "fixtures"
PKG = pathlib.Path(__file__).parent.parent / "dokimasia"

NETWORK_TOKENS = ("urlopen(", "requests.get(", "requests.post(", "http.client.",
                  "HTTPSConnection(", "smtplib.", "create_connection(", "opener.open(")

# The rule below is about LINK FETCHING, and classify.py was the only module that needed
# HTTP. Fase M adds exactly one more, for one purpose: `matrix_send.py` PUTs an
# m.room.message to @dokimasia's own homeserver. It never opens a URL that came out of a
# mail — every request path is `/_matrix/client/v3/...` on the configured base, pinned by
# tests/test_matrix_send.py::MatrixSendTouchesNothingButTheHomeserverTest.
# VT is explicitly authorized external reputation lookup, pinned GET-only API,
# no link visiting/redirects. Request construction is tested in test_virustotal.
# RDAP (Wave 2 / Rank 5b) is explicitly authorized domain-only registration-date lookup
# via rdap.org IANA bootstrap (max 1 HTTPS public-host redirect; never visits mail URLs).
# Investigator (Phase 2) posts ONLY to the configured `[investigator_llm]`/`[llm]` endpoint.
# Passive intel (Phase 2) queries ONLY crt.sh for a public registrable domain (zero redirects).
# Web verify (Phase 3, opt-in) queries ONLY configured search APIs and SSRF-validated
# canonical HTTPS paths on the authenticated sender's registrable domain (never email links).
# A2A client (Phase 3, opt-in) posts ONLY to operator-configured per-mailbox agent endpoints.
# Auto-update (opt-in) queries ONLY operator-configured HTTPS OCI Distribution v2 registries
# and public-IP-validated HTTPS blob redirects (never email content or mail links).
# Egress proxy (Point 3 / PR 3.5) enforces static config-derived CONNECT allowlists and
# Path B canonical GET-only lookups (never visits arbitrary email links).
# IMAP client (Point 3 / PR 3.5) uses socket.create_connection ONLY to open the operator's
# configured DOKIMASIA_IMAP_PROXY CONNECT tunnel before wrapping end-to-end IMAP TLS.
NETWORK_ALLOWED = (
    "a2a_client.py", "auto_update.py", "classify.py", "egress_proxy.py", "imap_client.py",
    "investigator.py", "matrix_send.py", "passive_intel.py", "rdap.py", "virustotal.py",
    "web_verify.py",
)


def _network_users() -> dict[str, list[str]]:
    """module name -> the network tokens it contains (docstrings excluded is overkill)."""
    found = {}
    for path in sorted(PKG.glob("*.py")):
        hits = [t for t in NETWORK_TOKENS if t in path.read_text()]
        if hits:
            found[path.name] = hits
    return found


class OnlyTheClassifierSpeaksHttpTest(unittest.TestCase):
    def test_no_module_but_the_classifier_can_reach_the_network(self):
        users = _network_users()
        self.assertEqual(list(users), sorted(NETWORK_ALLOWED), users)

    def test_the_classifier_posts_to_the_configured_endpoint_and_nothing_else(self):
        cfg = mock.MagicMock(base_url="https://ollama.com/v1", timeout=5, model="m",
                             max_tokens=800)
        captured = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, size=-1):
                return b'{"choices":[{"message":{"content":"{}"}}]}'

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            return Resp()

        with mock.patch("urllib.request.urlopen", fake_urlopen):
            try:
                classify.call(cfg, "prompt", "key")
            except Exception:
                pass            # the response shape is irrelevant here; the URL is the point
        self.assertEqual(captured["url"], "https://ollama.com/v1/chat/completions")

    def test_investigator_posts_only_to_configured_llm_endpoint(self):
        from dokimasia import config, investigator
        llm_cfg = config.LlmCfg(base_url="https://llm.example/v1", model="m", key_env="KEY", timeout=5)
        captured = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, size=-1):
                return b'{"choices":[{"message":{"content":"{}"}}]}'

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            return Resp()

        with mock.patch.object(investigator, "_resolve_api_key", return_value="k"), \
             mock.patch("urllib.request.urlopen", fake_urlopen):
            investigator._default_transport([{"role": "user", "content": "hi"}], llm_cfg)
        self.assertEqual(captured["url"], "https://llm.example/v1/chat/completions")

    def test_passive_intel_queries_crtsh_only_for_public_registrable_domain(self):
        from dokimasia import passive_intel
        seen = []

        def fake_transport(url, timeout):
            seen.append(url)
            return 200, b"[]"

        passive_intel.fetch_ct_first_seen("example.org", transport=fake_transport)
        self.assertEqual(seen, ["https://crt.sh/?q=example.org&output=json"])
        seen.clear()
        passive_intel.fetch_ct_first_seen("http://evil.example/phish?x=1", transport=fake_transport)
        self.assertEqual(seen, [])

    def test_web_verify_refuses_email_tracking_links_and_private_ips(self):
        from dokimasia import web_verify
        called = []

        def boom_fetch(*args, **kwargs):
            called.append(args)
            raise AssertionError("must not fetch unsafe URL")

        # Query-bearing tracking link refused before DNS/connect.
        r1 = web_verify.fetch_canonical_domain_page(
            "https://example.org/click?token=secret", expected_reg_domain="example.org",
            https_fetch=boom_fetch,
        )
        self.assertFalse(r1["ok"])
        # Foreign domain refused before DNS/connect.
        r2 = web_verify.fetch_canonical_domain_page(
            "https://evil.org/contact", expected_reg_domain="example.org",
            https_fetch=boom_fetch,
        )
        self.assertFalse(r2["ok"])
        # Private/loopback DNS answer refused before TCP connect.
        r3 = web_verify.fetch_canonical_domain_page(
            "https://example.org/contact", expected_reg_domain="example.org",
            resolver=lambda h, p: [(2, 1, 6, "", ("127.0.0.1", 443))],
            https_fetch=boom_fetch,
        )
        self.assertFalse(r3["ok"])
        self.assertEqual(called, [])

    def test_a2a_client_posts_only_to_configured_agent_endpoint(self):
        from dokimasia import a2a_client
        seen = []

        def fake_transport(url, headers, body, timeout):
            seen.append(url)
            return 200, b'{"jsonrpc":"2.0","id":"1","result":{"answer":"ok","risk_hint":"low"}}'

        agent = {"name": "hermes", "endpoint": "https://hermes.example/a2a", "privacy_tier": "entity_only"}
        res = a2a_client.query_agent(
            None, "user@example.org", agent, question="Check domain",
            context={"sender_domain": "example.org"}, transport=fake_transport,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["advisory_only"])
        self.assertEqual(seen, ["https://hermes.example/a2a"])


class RemoteImagesAreNeverLoadedTest(unittest.TestCase):
    """Robin, 2026-11-02: "also don't load remote images".

    Two separate claims, both tested: nothing connects to the pixel, and the per-recipient
    tracking URL never reaches the model either — a tracking id identifies the mail, so it is
    not evidence, just an identifier leaking out of the house.
    """

    def test_a_tracking_pixel_is_not_fetched_and_its_url_never_reaches_the_model(self):
        boom = mock.Mock(side_effect=AssertionError("dokimasia tried to load a remote image"))
        raw = (FIX / "tracking_pixel.eml").read_bytes()
        with mock.patch("urllib.request.urlopen", boom), \
             mock.patch("socket.create_connection", boom):
            msg = features.parse_message(raw)
            body = features.body_text(msg)
            links = features.extract_links(msg)
            facts = features.sender_facts(msg, ("Picnic",))
            sig = signals.rule_signals(msg, brands=("Picnic",), brand_domains=("picnic.app",),
                                       history_hits=3, sent_to=1)
            prompt = classify.build_prompt(facts, sig["auth"], sig, body, links,
                                           features.risky_attachments(msg), 6000)
        self.assertFalse(boom.called)
        self.assertNotIn("track.picnic-ads.example", prompt)
        self.assertNotIn("8f3a9c2e1b", prompt)
        self.assertIn("picnic.app/acties", prompt)     # the real link stays, as evidence
        self.assertIn("Bekijk de acties", prompt)      # and so does its visible text


class ParsingAMailNeverTouchesTheNetworkTest(unittest.TestCase):
    def setUp(self):
        self.boom = mock.Mock(side_effect=AssertionError("dokimasia tried to open something"))

    def test_reading_links_and_scoring_opens_no_connection(self):
        raw = (FIX / "dhl_lookalike.eml").read_bytes()
        with mock.patch("urllib.request.urlopen", self.boom), \
             mock.patch("socket.create_connection", self.boom), \
             mock.patch("socket.socket.connect", self.boom):
            msg = features.parse_message(raw)
            links = features.extract_links(msg)
            facts = features.sender_facts(msg, ("DHL",))
            sig = signals.rule_signals(msg, brands=("DHL",), brand_domains=("dhl.com",),
                                       history_hits=0, sent_to=0)
            prompt = classify.build_prompt(facts, sig["auth"], sig, features.body_text(msg),
                                           links, features.risky_attachments(msg), 6000)
            decision = policy.decide(classify.Verdict(verdict="phishing", confidence=0.9,
                                                      category="other", reasons=[]), sig)
        self.assertFalse(self.boom.called)
        self.assertTrue(links, "the fixture has links; they are parsed, not opened")
        self.assertIn("dhl-pakket-track.com", prompt)   # the href reaches the model as *text*
        self.assertEqual(decision.route, "review")


if __name__ == "__main__":
    unittest.main()
