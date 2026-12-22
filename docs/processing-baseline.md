# Processing performance and compatibility

## Local comparison on 18 December 2026

The release target is unchanged detection, mailbox actions and service performance. This comparison covers source-level behavior on macOS ARM64 with CPython 3.14.2. The release still needs Linux runtime, provider and upgrade measurements.

[The harness](../scripts/measure_processing.py) runs the existing 28-case detection benchmark and passes 14 synthetic EML fixtures through `main.process_uid`. The latter uses a fresh in-memory store per message, a fixed safe primary verdict, simulated IMAP and disabled extraction. The timer includes test doubles and local processing, excluding store construction and close. Network connections are blocked. The harness compares fixture hashes, rule floors, hard hits, selected actions, recorded mailbox calls, primary model call counts and the complete detection benchmark. It exits unsuccessfully on any mismatch. The timings are descriptive.

All comparisons matched [dev at 9c314a1](https://github.com/rvleij/dokimasia/commit/9c314a156fea5a061247f7212f6eb36d08af2c9f). The benchmark detected 20 of 20 attack fixtures with zero hard false positives across eight benign fixtures. The 14 EMLs produced ten unchanged messages, three flag-only actions and one flag-and-move, with one simulated primary classification per message. These are small, fixed samples. They cannot establish accuracy on unseen mail or model behavior with a real provider.

Each run had two warm-ups and 20 measured rounds. Values below are medians of run statistics. The last two rows are five alternating pairs with the same hash seed and 1,400 measured messages per revision. Every run is included.

| Source | Runs | 28 cases, ms | 14 messages, ms | Messages/s | p50 ms | p95 ms | p99 ms | Thread CPU ms/mail |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v2026.12.8 reference | 1 | 56.69 | 121.93 | 112.40 | 7.58 | 22.52 | 24.89 | — |
| dev before edits | 3 | 60.60 | 133.30 | 102.06 | 8.24 | 23.00 | 28.52 | — |
| dev paired | 5 | 56.90 | 121.63 | 112.11 | 7.50 | 22.12 | 24.89 | 8.84 |
| Wave 1 paired | 5 | 57.15 | 113.89 | 118.98 | 7.05 | 21.57 | 25.28 | 8.32 |

Before the final optimization, seven pairs showed variable throughput and a p99 peak of 99.78 ms for the candidate and 70.04 ms for dev. Profiling showed repeated MIME text decoding by independent checks. The final implementation reuses up to 16 decoded parts of at most 65,536 characters each for one message and clears them on return or exception. In the final pairs p99 ranged from 24.45 to 35.32 ms on dev and 22.16 to 34.49 ms on Wave 1. Median p99 and standalone benchmark duration were slightly higher on Wave 1. Neither increased consistently across pairs. Recheck under representative load before rollout.

## Repeat the comparison

Use the same interpreter, dependencies and machine for both checkouts. Run from the candidate directory with `BASE` set to the absolute path of a clean reference checkout. Alternate the order over several runs. Give each output a unique name if retaining multiple samples.

```bash
export PYTHONHASHSEED=0
python3 scripts/measure_processing.py --root "$BASE" --output /tmp/reference.json
python3 scripts/measure_processing.py --output /tmp/candidate.json --compare /tmp/reference.json
```

## Release checks still required

1. On a disposable Linux host run `python3 scripts/test_disposable_pg.py`, `bash scripts/verify-bootstrap.sh` and the [extractor tests](attachment-extraction.md). Record actual runtime privileges, AppArmor setting, mounts, service environment names, network and socket access. Confirm tests executed and worker and extractor image revisions match.
2. Repeat a fresh installation and an [in-place upgrade and rollback](updating.md) from the previous release using disposable data. Verify the migration ledger, cursors, outstanding actions, signed links, decisions, notifications, direct login, SSO and operator update path. Check a second mailbox while the first is busy. Keep one writer per mailbox.
3. Alternate old and new builds on the same host and database snapshot. Include normal and large supported documents, multilingual OCR, catch-up, Sent Watch, background investigation, scheduled jobs and portal actions. Repeat with a controlled simulator and an approved cloud endpoint using only synthetic mail. Measure receipt-to-action p50/p95/p99, throughput, backlog age, CPU, peak memory, extraction completion, provider latency, calls, retries, tokens, cost and portal latency.
4. Check [inspection coverage](architecture.md#intake-limits-and-inspection-coverage) and the worker health count during interruptions. Verify later mail progresses, partial evidence stays visible and completed warnings survive. Stop rollout for a changed legitimate action, lost coverage, unexpected provider use or reproducible slowdown beyond the measured baseline variation.
