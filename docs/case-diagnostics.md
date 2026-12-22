# Message Analysis Timeline and Case Diagnostics

Open a message in **Mail Stream** or its mail decision page. Expand **Message Analysis Timeline** to see how long each phase took, which checks triggered another review, and what the mailbox worker did. The local reference looks like `M-1842`. A message can have a reference even if it never required a decision.

To investigate a problem, open the detailed report and choose **Copy Markdown**. If the browser blocks clipboard access, select the report and copy it manually. Operators can also use **Status → Case Diagnostics**. Enter a message reference, a decision number such as `170` or `#170`, and optionally select a mailbox. A number alone always means a mail decision. Research cases have a separate identity. Access is limited to mailboxes you can read.

The English report uses relative times, software versions, measurements, and fixed outcome and reason codes. Before sharing it, check whether the sequence of events, lengths or timings could identify a sensitive incident. Describe the symptoms and expected behavior separately. Keep the local reference for your own follow-up. No report is sent automatically.

## Reading timings

- A run is one processing attempt. Additional attempts can represent investigator retries, an explicit request for review, or actions applied later by the mailbox worker.
- Offsets start at the first displayed run. Gaps can include time waiting for a worker or a human. Durations use monotonic clocks. A parent phase includes work such as model retries and nested attachment operations, so adding every line overcounts processing time.
- An attachment's duration includes the socket round trip. Server metrics separate the lock wait and sandbox execution. OCR page numbers refer to the bounded pages inspected. A socket timeout alone cannot tell you if OCR started. Missing measurements differ from a measured zero.
- Partial history can result from retention, a worker interruption, or a failed or bounded write. A run with no completion remains marked incomplete. Reports show up to the latest 64 runs and 1,024 processing events, plus up to 64 recorded human decisions. A run records up to 256 events.
- Older messages can lack measurements. Looking up a report never fetches or reprocesses mail. An action without a verified message association cannot be included safely.

## Configuration and operation

After upgrading the worker, extractor and portal together and applying the ordered database migrations, no extra service or volume is required. In `instance.toml` the defaults are

```toml
[telemetry]
enabled = true
retention_days = 30
```

Choose 1–365 days. Restart the affected services after changing the instance configuration. Disabling collection leaves previously collected records available until expiry. The window starts at processing time, including for catch-up. Ops runs hourly cleanup in bounded batches. Portal queries apply the configured cutoff even if cleanup has fallen behind. Check the last successful cleanup and dropped measurements in **Status**. If cleanup is stale, check the ops scheduler and PostgreSQL availability. Existing mail, audit and decision evidence and database backups follow their own retention policies.

**Statistics** shows timings and counts for the available history within 30 days. OCR attempts and failures in diagnostics count per extraction, including rechecks. The older evidence summary counts messages. Its timeout and budget counters can overlap successful scans on the same message and include historical coverage flags. An earlier image timeout flag may describe a request timeout.

Workers use an independent PostgreSQL connection per recording thread and small batches. Allow connection headroom for the mailbox and investigator threads. Following a write failure the recorder backs off for 30 seconds. Errors do not authorize any additional IMAP operations or modify policy. The extractor keeps network access and Docker logging disabled. It returns bounded diagnostics on its existing local channel. A legacy peer can still return ordinary extraction results without server timings.

The database keeps the local mailbox address, UIDVALIDITY and UID in a lookup table. The report excludes those values and local case, job and message identifiers. No message bodies, subjects, filenames, headers, OCR excerpts, hostnames, raw parser errors, model prompts, tool arguments or actor names are copied into telemetry. Use the original mailbox separately if the incident requires inspecting headers.

## Understanding a decision

For the exact end-to-end decision flowchart matching the steps recorded here, see [`docs/decision-flow.md`](decision-flow.md).

After migration 010, expand **Message Analysis Timeline** and read the verdict and review summaries. Expand a run to see its checks in evaluation order and the operations timed during that run. A review request, a retry, an investigator recommendation, an accepted human choice and a verified mailbox action are separate facts. The worker can recommend an action that never succeeds. Use the actual receipt to determine what happened to the message.

A check marked `triggered` satisfied its condition. This includes positive observations such as having a sender history. Look for an actual level change before attributing a warning to that check. Levels 0–3 mean safe, review, suspicious and phishing. Review the first increase and the final assessment together. A rule can raise the minimum level even when the classifier reports safe. A later check can support a warning without raising it again.

| Result | Interpretation |
|---|---|
| `no_match` | The recorded condition evaluated false. |
| `suppressed` | A guard or previous finding discounted the signal. |
| `skipped` | The worker bypassed the check, for example after an earlier decision. |
| `insufficient_evidence` | The worker lacked the input needed to decide. |
| `error` | A check or its dependency failed. |

**An absent check has no known result.** Some upstream sources return the same empty result for a failed lookup and a negative one. A code such as `no_detection_reported` describes what reached the rule. It cannot establish that the upstream inspection succeeded. An alternative evaluation tests a different assumption. It appears in the details and is excluded from the summary. Post-model, feedback and recheck evaluations show the later evidence or review step that caused the rules to run again.

### Coverage in decision schema 1

| Area | Recorded observations |
|---|---|
| Identity and sender | SPF, DKIM and DMARC conditions (including foreign `dkim=fail` brand injection), missing authentication, display-name collisions, mixed-script or zero-width display obfuscation, brand and lookalike domains, trusted sender and self-submission checks |
| History and conversation | Availability of correspondence and baseline evidence, thread changes, relationship maturity checks, style and infrastructure changes, unusual requests, mailbox policy preset suppressions, and prior feedback |
| Reputation and extraction | Spam score comparisons (when Rspamd is present), public reputation results, link obfuscation (`url_userinfo`, `url_ip_host`) and attachment findings, body and OCR coverage (benign unsupported buckets such as `.p7s` or text are omitted from `Errors and coverage gaps` while still counted in operations), account availability, passive footer IBAN detection, and comparison with verified or observed baselines |
| Classification and warning levels | Validated model verdict and confidence when available, rule floor changes, hard safeguards, compound risk checks, background observations, warning reductions and final assessment |
| Reviews and delivery | Automatic and requested investigations, grounded AI clears, logical first-time IBAN clears, retry and recovery, confidence checks, lowering blockers, human choices and mailbox receipts |

When reading a timeline for a cleared warning, look for the final clearing basis:

- **Grounded AI clear:** The background Investigator verified context with its read-only tools, rated the email safe at 85% confidence or higher, and zero hard safeguards or compound risk checks fired.
- **Logical first-time IBAN clear:** A single valid first-time bank account number fit an authentic conversation or established authenticated business under strong authentication with zero risk signals, and was recorded as a locked first baseline.
- **Passive IBAN suppressed:** A bank account number appeared only in a newsletter, signature, legal footer, or automatic-debit confirmation with no payment request, so it was ignored.
- **Policy preset suppressed:** A routine non-sensitive referral on an `inbound_support` mailbox bypassed an unnecessary hold while credential, payment, and hard security checks stayed active.

This covers the named decision points. Older runs can have timings without decision history. A partial run, a missing link, or an expired record can leave the reason unknown. Looking up a report never runs a detector or model again.

### Sharing an issue report

The local portal shows recorded numeric comparisons. English Markdown format 2 uses low (below 0.50), medium (0.50 to below 0.85) or high (0.85 or higher) confidence bands. These bands describe a reported score. The recorded comparison outcome tells you whether a gate passed. Private switches, numeric thresholds, spam scores, internal links and local identifiers stay out of Markdown. Step numbers preserve processing order, with decimal suffixes for checks grouped in one record. A reference to another run requires a verified association within the same delivery. Chronology alone cannot establish cause.

Two abbreviated synthetic examples illustrate the difference.

**False alarm on a routine invoice**

```text
payment_anchor   no_match     comparison_matched
classification   ok           model_verdict       before=0 after=1 floor=safe
assessment       ok           model_verdict       verdict=review action=flag_only
```

The account matched the baseline. The model raised the warning. A reviewer should inspect the original invoice locally to understand the classification.

**Missed account change in a scan**

```text
ocr_coverage     no_match               ocr_no_text
payment_anchor   insufficient_evidence  account_missing
assessment       ok                     no_warning   verdict=safe floor=safe
```

No account was available to compare. This differs from a successful match. Use the original document to check whether the extractor missed a visible account.

### History, upgrades and limits

Apply the ordered migrations before upgrading the portal and workers. Migration 010 adds nullable local links between card requests, human decisions and processing runs. Existing records stay readable without backfilling causes. A random link on a card and audit entry follows the lifetime of those operational records. The corresponding analysis run and its diagnostic association expire under telemetry retention. No card secret is copied into the report.

The software, policy, template and decision schema revisions describe the original run. Public detection pack revisions identify the loaded built-in SaaS and tactic content. Custom packs, private model names, mutable aliases and unrecognized provider revisions have no public revision. The portal compares known versions for the same role across runs. This history explains the recorded choices and cannot reproduce nondeterministic model output. When changing a policy or template, update its recording revision and preserve support for reading previous versions. Register new public pack content in the revision allowlist.

The recorder batches up to 12 adjacent routine checks per event row. It reserves the last 24 of 256 rows for important events, including eight for completion and action results. Capacity limits mark history partial. The existing collection switch, retention period and worker backoff apply. Monitor dropped measurements in Status. To measure latency and row storage locally with synthetic messages on disposable PostgreSQL, run `python3 scripts/test_disposable_pg.py -v -j1 tests.test_decision_parity tests.benchmark_decision_history`. This measures intake alone and intake plus three simulated reviews. It excludes transport latency, queue waits, indexes and database maintenance.
