# Evidence for narrow domain comparisons

Reviewed on 20 December 2026. All checks below were offline at message
classification time. No links from mail were followed. The review used public
documentation, source data and published register snapshots at the pinned
revisions below. The network policy prevented direct access to vendor websites.

## Click tracking

The additional entries in [fp_domains.py](../dokimasia/fp_domains.py) require
corroboration of the exact domain. A provider's name, neighbouring number,
CNAME, prior mail or common hosting alone cannot establish this. Only the
listed routes qualify. An entry has no effect on shared-sender handling, QR
ownership, passive DNS or the existing `TRACKER_DOMAINS` set.

| Service | Domains and scope | Evidence |
| --- | --- | --- |
| Brevo, transactional links | `sendibt2.com` and `sendibt3.com`, path `/tr/cl/` with a token | [Apache SpamAssassin's route definitions](https://github.com/apache/spamassassin/blob/da6e308399f166d03dd0266b9bc290952694b7d9/rules/25_url_redirectors.cf#L156-L157) and [SpamScanner's registry-checked Brevo family](https://github.com/spamscanner/spamscanner/blob/6e029f3c205fe557643c17ccbaacc62afda34edc/src/providers.js#L59-L62) |
| Brevo, marketing or transactional links | `sendibm1.com`, `sendibm2.com`, `sendibm3.com`, path `/mk/cl/` or `/tr/cl/` with a token | [Trocker's click routes](https://github.com/trockerapp/trocker/blob/677a7f46add9309820924677e8cbbeda591821ea/chrome/tracker-data.js#L355-L368), [Rspamd's redirectors](https://github.com/rspamd/rspamd/blob/ca671d218ec6713f9bac105c67732e8d3d35997a/conf/maps.d/redirectors.inc#L793-L796) and the Brevo family above |
| Mailchimp | Additional `list-manage1.com` and `list-manage2.com`, only `/track/click` with a query | [Rspamd](https://github.com/rspamd/rspamd/blob/ca671d218ec6713f9bac105c67732e8d3d35997a/conf/maps.d/redirectors.inc#L501-L503) and [SpamScanner](https://github.com/spamscanner/spamscanner/blob/6e029f3c205fe557643c17ccbaacc62afda34edc/src/providers.js#L16-L23) list both. [Trocker](https://github.com/trockerapp/trocker/blob/677a7f46add9309820924677e8cbbeda591821ea/chrome/tracker-data.js#L263-L275) documents the family route, including the first numbered host, the existing `list-manage.com` and Mandrill's `mandrillapp.com`. |
| Twilio SendGrid | Existing `sendgrid.net` (`/ls/click`, `/wf/click`, `/uni/ls/click`). No new provider domain required. | [SendGrid's own SDK guide](https://github.com/sendgrid/sendgrid-python/blob/76788e70a76b11ce2990821f190e52f887ab9ed6/USAGE.md) identifies `100.ct.sendgrid.net` as default link branding. [SpamAssassin](https://github.com/apache/spamassassin/blob/da6e308399f166d03dd0266b9bc290952694b7d9/rules/25_url_redirectors.cf#L130) covers `/ls/click`, and [Trocker](https://github.com/trockerapp/trocker/blob/677a7f46add9309820924677e8cbbeda591821ea/chrome/tracker-data.js#L468) covers `/ls/click`, `/wf/click`, and `/uni/ls/click`. |
| ActiveCampaign | `acemlna.com`–`acemlnd.com`, `emlnk.com`, `emlnk1.com`–`emlnk9.com`, only `/lt.php` with a query | [Apache SpamAssassin](https://github.com/apache/spamassassin/blob/da6e308399f166d03dd0266b9bc290952694b7d9/rules/25_url_redirectors.cf#L112-L127), [SpamScanner](https://github.com/spamscanner/spamscanner/blob/6e029f3c205fe557643c17ccbaacc62afda34edc/src/providers.js#L71-L77), and [Rspamd](https://github.com/rspamd/rspamd/blob/ca671d218ec6713f9bac105c67732e8d3d35997a/conf/maps.d/redirectors.inc#L81) (`acemlnb.com`, [L276](https://github.com/rspamd/rspamd/blob/ca671d218ec6713f9bac105c67732e8d3d35997a/conf/maps.d/redirectors.inc#L276) `emlnk9.com`). |
| Omnisend | `soundestlink.com`, path `/ce/c/` with a token | [Apache SpamAssassin](https://github.com/apache/spamassassin/blob/da6e308399f166d03dd0266b9bc290952694b7d9/rules/25_url_redirectors.cf#L158) and [SpamScanner](https://github.com/spamscanner/spamscanner/blob/6e029f3c205fe557643c17ccbaacc62afda34edc/src/providers.js#L136-L137). (`omnisendlink.com` and `omniaut1.com` are omitted until corroborated across two sources.) |
| Mailjet | `mjt.lu`, path `/lnk/` with a token | [Apache SpamAssassin](https://github.com/apache/spamassassin/blob/da6e308399f166d03dd0266b9bc290952694b7d9/rules/25_url_redirectors.cf#L153), [SpamScanner](https://github.com/spamscanner/spamscanner/blob/6e029f3c205fe557643c17ccbaacc62afda34edc/src/providers.js#L49-L50), and [Rspamd](https://github.com/rspamd/rspamd/blob/ca671d218ec6713f9bac105c67732e8d3d35997a/conf/maps.d/redirectors.inc#L574). |
| GetResponse | Exact host `app.getresponse.com` only, `/email_marketing_click.html` or `/r` with a query | [Apache SpamAssassin](https://github.com/apache/spamassassin/blob/da6e308399f166d03dd0266b9bc290952694b7d9/rules/25_url_redirectors.cf#L135-L136) and [Rspamd](https://github.com/rspamd/rspamd/blob/ca671d218ec6713f9bac105c67732e8d3d35997a/conf/maps.d/redirectors.inc#L333). Restricted to the exact host `app.getresponse.com` so other `getresponse.com` pages never qualify. |

For compatibility the existing Mailchimp, Mandrill and SendGrid entries also
accept the exact `/click` and `/track` routes. The pre-existing
`mailchimpapp.net` association could not be independently confirmed and is
restricted to explicit mailbox approvals. Other pages on these domains
do not qualify by provider identity. The review found no basis for accepting
all of `mailchimp.com`, `sendgrid.com`, `brevo.com` or `getresponse.com`.

[SpamScanner's provider catalogue](https://github.com/spamscanner/spamscanner/blob/6e029f3c205fe557643c17ccbaacc62afda34edc/src/providers.js#L16-L135)
also records established SES, Salesforce, Constant Contact, Klaviyo, Campaign
Monitor, iContact and SparkPost routes. Their existing handling is unchanged.
The source lists additional numbered families. No wildcard or range is inferred.

### Decision boundary

Compare exposed destinations first. A conflicting target retains a warning.
For an opaque link on a reviewed route, require a single From, trusted DMARC,
a visible address belonging to the sender's own tenant, complete inspection and
no conflicting brand, shortener or threat evidence. The new provider entries
require explicit aligned `header.from`. Existing routes and exact human-approved
mailbox host pairs accept an edge DMARC pass without that property and check
alignment whenever supplied. Host approval applies only to the named host.
No network call resolves a token. The result describes the wrapper and does
not certify its destination.

## Brand collisions

The [German brand pack](../dokimasia/brands/de.json) defines the protected
domains. A reviewed comparison applies to the exact From host only. It also
requires explicit aligned DMARC and an unambiguous single From. A contrary
brand in the display name or subject prevents an exception. All remaining
brands are checked, and personal supplier, OCR, QR and link comparisons retain
the original fuzzy match.

* **DekaBank and EDEKA.** The ESMA interim MiCA register identifies DekaBank
  Deutsche Girozentrale, supervised by BaFin, with LEI
  `0W2PZJM8XOY22M4GG883` and website `www.deka.de/deka-gruppe`.
  The [register CSV mirror](https://github.com/ColdAI-org/clprouter/blob/8acbc21787280dc6f850de4d2bbf0378e4011028/registry-data/sources/esma/CASPS.csv#L87),
  [Digital Euro Association record](https://github.com/DigiEuro/micardashboard/blob/87070789a2385e58db429fe9860f1b56d79e2a92/entities/dekabank-deutsche-girozentrale.html#L129-L149)
  and [15 December register export](https://github.com/sebastianfoerste/micar-register-observatory/blob/655afbd9ef3270477beb9daf895c71b8dddb4c28/data/exports/casps.csv#L90)
  agree. These are separate publications of the same official register.
  The reviewed sender is `deka.de` and only the `edeka.de` and `edeka.com`
  comparisons are skipped. This grants no EDEKA ownership.
* **GEEKOM and Telekom.** [GEEKOM's published guide](https://github.com/GEEKOMOfficial/geekom-a9-mega-local-llm-benchmarks/blob/51edad66b7050b432d4c883fd0f96446224fb64a/README.md)
  identifies `geekompc.com`. It does not establish control of `geekom.de`.
  That sender remains subject to both Telekom comparisons. An authenticated
  candidate receives the `unverified` diagnostic until authoritative evidence
  for that exact sender becomes available.

The diagnostic lists contain fixed decision codes only. See
[paired regression cases](../tests/test_fp_domains.py) for acceptance,
rejection, incomplete inspection and independent warnings.

## Shared mailbox provider comparisons

[Posteo's own project](https://github.com/posteo/scrambler-plugin/blob/cf23c9998fafb087937ddf1f9b711471fff1f8ef/README.md#L61)
identifies Posteo e.K. at `posteo.de`.
[Thunderbird's provider registry](https://github.com/thunderbird/autoconfig/blob/713ec7c20488a519281240a293d22b17cbf3ef84/ispdb/posteo.de.xml#L3-L57)
lists `posteo.de` and `posteo.net` under that provider. Both are already
in Dokimasia's shared consumer mailbox list. [PostNL's shipping integration](https://github.com/postnl/postnl-magento2/blob/cbce05d0933747ea1b861c467701dc452955ef14/Service/Shipment/EpsCountries.php#L9)
identifies its developer documentation under `postnl.nl`, the domain in the
[Dutch brand pack](../dokimasia/brands/nl.json).

These sources support exactly two directional comparisons. The From host must be
`posteo.de` or `posteo.net`, and the protected domain must be `postnl.nl`.
The same pairs apply in the curated brand and personal vendor checks. Each
check continues looking for other matches. Provider authentication establishes
no trust in a particular customer and grants no ownership of any other domain.

The first pass reports both matches when present. A post-model comparison
requires an otherwise isolated collision, a complete high-confidence safe
assessment, a single authenticated From with explicit aligned DMARC and
a short, inspectable message. Brand claims in the display name, subject or
body, reply redirection, links, attachments, sensitive requests and threat
evidence retain the warning. A dotted software version alone does not count
as a link. QR, OCR and independent warnings keep their original checks.
The trace records `reviewed_pair` for each suppressed comparison.

See [provider comparison tests](../tests/test_provider_collision.py) for
both paths, including unauthenticated messages, ambiguous content and
requests that change during an established exchange.
