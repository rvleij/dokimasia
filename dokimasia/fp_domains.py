"""Reviewed exceptions for sender and visible-link comparisons only.

See docs/fp-domain-sources.md. These records grant no ownership, QR, reputation,
CNAME or cross-mailbox trust. Never populate them from message observations.
"""

# Exact registrable domains. A trailing slash denotes a path with an opaque
# token. Other paths require a query string. No guesses about numbered hosts.
CLICK_PATHS = {
    "sendibt2.com": ("/tr/cl/",),
    "sendibt3.com": ("/tr/cl/",),
    "sendibm1.com": ("/mk/cl/", "/tr/cl/"),
    "sendibm2.com": ("/mk/cl/", "/tr/cl/"),
    "sendibm3.com": ("/mk/cl/", "/tr/cl/"),
    "list-manage1.com": ("/track/click",),
    "list-manage2.com": ("/track/click",),
    # ActiveCampaign (corroborated: SpamAssassin, SpamScanner, Rspamd)
    "acemlna.com": ("/lt.php",),
    "acemlnb.com": ("/lt.php",),
    "acemlnc.com": ("/lt.php",),
    "acemlnd.com": ("/lt.php",),
    "emlnk.com": ("/lt.php",),
    "emlnk1.com": ("/lt.php",),
    "emlnk2.com": ("/lt.php",),
    "emlnk3.com": ("/lt.php",),
    "emlnk4.com": ("/lt.php",),
    "emlnk5.com": ("/lt.php",),
    "emlnk6.com": ("/lt.php",),
    "emlnk7.com": ("/lt.php",),
    "emlnk8.com": ("/lt.php",),
    "emlnk9.com": ("/lt.php",),
    # Omnisend (corroborated: SpamAssassin, SpamScanner)
    "soundestlink.com": ("/ce/c/",),
    # Mailjet (corroborated: SpamAssassin, SpamScanner, Rspamd)
    "mjt.lu": ("/lnk/",),
}

# Exact hostnames only — used when the parent registrable domain also hosts
# corporate sites or user-created forms that must never qualify globally.
EXACT_HOST_CLICK_PATHS = {
    "app.getresponse.com": ("/email_marketing_click.html", "/r"),
}

# Existing providers also accept the legacy /click and /track forms. Keep
# unrelated pages, such as a hosted signup form, out of the exception.
LEGACY_CLICK_PATHS = {
    "sendgrid.net": ("/ls/click", "/wf/click", "/uni/ls/click", "/click", "/track"),
    "list-manage.com": ("/track/click", "/click", "/track"),
    "mandrillapp.com": ("/track/click", "/click", "/track"),
    "mailchimpapp.net": (),  # no independently verified routes
}

# Exact (From host, protected domain) pairs only. A candidate is diagnostic
# until independently verified. Each domain of a brand is reviewed separately.
COLLISION_CANDIDATES = {
    ("geekom.de", "telekom.de"): "Telekom",
    ("geekom.de", "telekom.com"): "Telekom",
    ("deka.de", "edeka.de"): "EDEKA",
    ("deka.de", "edeka.com"): "EDEKA",
}
REVIEWED_COLLISIONS = frozenset({
    ("deka.de", "edeka.de"),
    ("deka.de", "edeka.com"),
})

# Consumer mailbox providers may match these exact protected domains in
# either sender comparison. They require a separate post-model safety check.
PROVIDER_COLLISIONS = frozenset({
    ("posteo.de", "postnl.nl"),
    ("posteo.net", "postnl.nl"),
})

TRACKER_DECISIONS = frozenset({
    "provider", "approved_host", "unverified", "auth", "foreign_anchor",
    "brand_claim", "conflicting_target", "incomplete", "threat", "shortener",
    "ambiguous_sender",
})
COLLISION_DECISIONS = frozenset({"reviewed_pair", "unverified", "auth", "brand_claim"})
