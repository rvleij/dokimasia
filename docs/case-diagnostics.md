# Message Analysis Timeline and Case Diagnostics

Open any message in **Mail Stream** or its decision page and expand **Message Analysis Timeline** to inspect phase timings, triggered checks, and mailbox worker receipts. Operators can also look up local message references (`M-1842`) or decision numbers (`170` / `#170`) under **Status → Case Diagnostics** (scoped strictly to mailboxes you can read).

Use **Copy Markdown** in the detail view to export a redacted English summary (relative timings, software versions, outcomes, and reason codes — no raw bodies, subjects, headers, OCR snippets, hostnames, or local IDs). Check before sharing that event sequences or timings do not identify a sensitive incident.

## Reading Timings

- Each **run** is one processing attempt (initial intake, investigator retry, explicit review request, or deferred worker action).
- Offsets start at the first shown run; parent phases include retries and nested attachment work.
- Attachment duration includes socket round-trip time; server metrics separate lock wait from sandbox execution.
- Reports keep up to 64 runs, 1,024 events (256 per run), and 64 human decisions. Looking up a report never fetches or reprocesses mail.

## Configuration

Enabled by default in `config/instance.toml`:

```toml
[telemetry]
enabled = true
retention_days = 30          # 1..365 days
```

`ops` prunes expired telemetry hourly, and portal queries apply the retention cutoff immediately. Workers record via small batches with a 30s backoff on write errors without altering mail policy.

## Understanding a Decision

See [`docs/decision-flow.md`](decision-flow.md) for the exact pipeline flowchart. Expand a run to trace checks in evaluation order:

| Result | Interpretation |
|---|---|
| `no_match` | Condition evaluated false. |
| `suppressed` | A guard or earlier finding discounted the signal. |
| `skipped` | Bypassed (for example after an earlier decision). |
| `insufficient_evidence` | Missing input (such as OCR returning no text). |
| `error` | Check or dependency failed. |

**An absent check has no known result.** Only checks marked `triggered` that change the warning level (0 = safe, 1 = review, 2 = suspicious, 3 = phishing) raised a floor. Always check the final worker **receipt** to confirm what actually happened in the mailbox.

### Recorded Coverage Areas

- **Identity & sender:** SPF/DKIM/DMARC (including `foreign_brand_dkim_fail`), missing auth, display-name collisions, mixed-script/zero-width obfuscation, lookalikes, and authenticated `smtp.auth=` skip checks.
- **History & conversation:** Correspondence/baseline availability, thread pivots, maturity, style/infra drift, policy preset suppressions, and prior feedback.
- **Reputation & extraction:** Rspamd (when enabled), public feeds, cache-first and rate-paced deferred VirusTotal domain checks (including late-hit escalations), deceptive links (`url_userinfo`, `url_ip_host`), attachment/OCR coverage (benign unsupported buckets like `.p7s` or `.txt` are omitted from `Errors and coverage gaps` while counted in operations), passive footer IBANs, and anchor comparisons.
- **Classification & delivery:** Validated model verdict/confidence, rule floors, hard invariants, compound vetoes, digest-verified Stage-2 refetch outcomes (`message_moved_to_folder` vs `message_unavailable`), Investigator clearing basis (**Grounded AI clear**, **Logical first-time IBAN clear**, **Passive IBAN suppressed**, **Policy preset suppressed**), human choices, and receipts.

### Sharing an Issue Report

Markdown format 2 maps scores to bands (`low` `< 0.50`, `medium` `0.50..0.85`, `high` `>= 0.85`) and strips private switches, numeric thresholds, spam scores, and local identifiers.

Example synthetic traces:

```text
# False alarm on a routine invoice (account matched baseline; model raised review)
payment_anchor   no_match     comparison_matched
classification   ok           model_verdict       before=0 after=1 floor=safe
assessment       ok           model_verdict       verdict=review action=flag_only

# Missed account change in a scan (OCR returned no text -> account missing, not matched)
ocr_coverage     no_match               ocr_no_text
payment_anchor   insufficient_evidence  account_missing
assessment       ok                     no_warning   verdict=safe floor=safe
```

To benchmark telemetry latency locally on disposable PostgreSQL:

```bash
python3 scripts/test_disposable_pg.py -v -j1 tests.test_decision_parity tests.benchmark_decision_history
```
