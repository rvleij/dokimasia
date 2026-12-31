# Checking false positives before release

Use one copy of the fixtures and replay driver against separate clean source
trees. The driver uses synthetic inputs and fixed opinions without a live
model, message retrieval, link visits or a live mailbox. Run from the newer
tree with the normal test dependencies installed.

```sh
python3 scripts/replay_false_positives.py --source-root ../previous --output /tmp/before.json
python3 scripts/replay_false_positives.py --output /tmp/after.json
python3 scripts/replay_false_positives.py --compare /tmp/before.json /tmp/after.json --output /tmp/diff.json
python3 -m unittest tests.test_fp_matrix tests.test_fp_replay
python3 scripts/replay_gap_suite.py --benchmark
```

The console shows aggregate counts only. Use `--output` to save case-level results.
Compare the same case IDs and fingerprints. Check every changed warning,
first risky turn (with and without history), gate, target and action. The 186
mail rows include 81 benign, 67 harmful and 38 ambiguous messages. The 14
mailbox cases exercise the writer separately. Report review-only and total
warning volume. Reject new harmful or ambiguous misses, changed protected
flags and unexplained regressions even when the totals improve. Repeat the
comparison between successive waves. The separate 2,304-case test freezes
the lowering outcomes, targets and primary reasons across level,
confidence, authentication, request type, sent proof, history and payment URL.

## Grounding sensitivity audit (`--sensitivity`)

Run `python3 scripts/replay_false_positives.py --sensitivity` (optionally with
`--output /tmp/sensitivity.json`) to verify deterministic grounding contracts
across four offline ToolBelt outcome modes: `none`, `dns_only`, `aged_domain`,
and `correspondence`. It confirms zero harmful misses, zero direct-vs-worker
disagreements, audit pivots staying held in every mode, and soft lookalikes
clearing strictly under `aged_domain` corroboration — printing aggregate counts
only to stdout (`passed`, `modes`, `failures`).

## Dual-lens evaluation

Every replay summary also reports a dual-lens view to verify both universal
safety and multi-mailbox adaptation:

- **Safety seatbelt lens:** Tracks harmful misses (must stay at zero), benign
  warning volume, review-only volume, first risky turns caught (with and without
  history), and direct-versus-worker agreement across the full corpus.
- **Multi-mailbox calibration lens:** Exercises deterministic offline probes across
  all four mailbox policy presets (`strict_personal`, `balanced`, `business_ap`,
  and `inbound_support`), non-Rspamd two-way correspondence parity, and missing or
  empty tool-grounding refusal — verifying that changed bank account numbers stay
  blocked under every preset, `strict_personal` holds both cold and inbound-only
  first-time business IBANs without prior outbound correspondence, `business_ap`
  allows authenticated aged first-time invoices, and `inbound_support` reduces cold
  referral noise through the full intake flow while keeping credential requests
  gated. When run against an earlier source tree that predates mailbox presets,
  unsupported probes are reported explicitly instead of crashing or fabricating
  passes.

## Shared mailbox provider checks

Run `python3 tests/test_provider_replay.py --compare ../previous` from the newer
tree. This additional 109-message synthetic comparison isolates the curated
brand and personal vendor checks, then runs both together. It compares 35
benign, 45 harmful and 29 ambiguous messages, including first risky turns
with and without history. Both trees use the same fixtures, fixed model
answers and simulated thread history. The comparison fails on unexpected
changes to warnings, blockers or verdicts. The separate
`python3 -m unittest tests.test_provider_intake` check exercises the actual
intake and action selection with an offline mailbox.

## Investigator upgrades

Run `python3 tests/test_upgrade_replay.py --compare ../previous` from the newer
tree. The same fixtures run against both versions offline. The 13 synthetic
upgrades include four legitimate and nine unwanted messages. A separate set
of 75 conversation turns covers 48 routine, 21 harmful and six ambiguous
messages, including first risky requests with and without history. All
opinions are fixed. The driver reports only aggregate counts.

Review warning severity and quarantine requests separately. A red inbox
flag still warns of phishing but leaves the message visible. Inspect every
change to a harmful or ambiguous case. The comparator rejects unexpected
changes to verdicts, reasons, mailbox actions and evidence. The PostgreSQL
integration tests separately exercise ownership, the alert, the requested
action and actual writer operations against an offline mailbox.

## Offline replay manifest comparator

Run `python3 scripts/compare_replay_manifests.py /tmp/before.json /tmp/after.json`
to compare two local JSON or CSV replay manifests keyed by `(suite, case_id)`.
It fails nonzero on swapped move/flag outcomes (even when aggregate totals match),
lost warnings, missing or duplicate case IDs, changed or dropped input fingerprints,
relabeled classes, deferred clearances, or unverified moves — without reading or
emitting raw mail, addresses, or domains.

## Extending the corpus

Ask for a random case ID, expected class, build and model version, rule codes
and floor, hard boolean, initial and investigator verdicts, confidence band,
authentication stamp and result codes, payment and invoice booleans, evidence
route, blockers, contract outcome, resulting level and mailbox effect. For
related turns use a random sequence ID and ordinal. For links record only a
provider class, whether the visible site matches the sender and whether a
destination was exposed or inspection incomplete. Record unknowns explicitly.
Do not collect raw headers, identities, subjects, URLs, domains, message IDs,
body, attachment text, payment details, free-form model responses or log dumps.

Recreate the condition using reserved examples. Pair each benign case with a
changed request or conflicting identity and test both with missing history.
Keep customer rows out of the repository. Synthetic rates describe this
corpus only. Estimate field impact on a separate labeled holdout, keeping
model, input set, mailbox history and settings fixed.

See [domain evidence](fp-domain-sources.md) and [edge configuration](imap-providers.md).
