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
