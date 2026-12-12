# Attachment Extraction Sandbox — Explicit Activation

Attachment inspection is inert by default. Only the exact process environment value `DOKIMASIA_ATTACHMENT_EXTRACTION=1` enables external attachment extraction. Unset, `0`, `true`, `yes`, or any other value keeps extraction disabled: attachment metadata records `status=disabled` without payload decoding, contacting the extractor, or falling back to in-process parsing. Existing body-payment detection remains active.

## Activation

In the open-source Docker Compose stack ([`compose.yaml`](../compose.yaml)), the offline extractor is defined under the optional `attachments` profile (`--profile attachments`) together with a volatile `tmpfs` IPC channel (`attachment-channel`):

```bash
# Set [features].attachment_extractor = true in config/instance.toml, then:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

Starting the default stack (`docker compose up -d`) does **not** opt in to attachment extraction. Never reset `RED` state, watermarks, or historical alert rows to enable or disable it.

*(For attested multi-container operator deployments using an explicit attachments overlay and [`deploy/release-overlays.json`](../deploy/release-overlays.json), see [`docs/deployment-integrity-operations.md`](deployment-integrity-operations.md) and [`docs/updating.md`](updating.md).)*

## Security Boundary & Format Coverage

The mailbox daemon keeps its standard non-root user, dropped capabilities, and default seccomp profile. Only the dedicated `attachment-extractor` container uses the vendored, minimized seccomp profile ([`deploy/seccomp-extractor.json`](../deploy/seccomp-extractor.json)) required to spawn inner `bubblewrap` sandboxes. Both the outer container and inner `bwrap` runtime are strictly offline (`network_mode: none`), read-only, non-root (`10001:10001`), capability-dropped (`cap_drop: [ALL]`), and bounded in CPU, memory (`512m`), processes (`pids_limit: 32`), file descriptors (`nofile: 64`), output size, and channel framing. No host credentials, Docker socket, IMAP passwords, or database mounts exist in the extractor container.

No in-process parsing fallback is allowed. Any extractor error or timeout is recorded as an explicit coverage gap (`sandbox_failed` / non-`ok` status), never treated as a clean result.

Supported formats inside the offline `network_mode: none` + `bubblewrap` sandbox (`dokimasia/attachment_worker.py`):
- **PDF:** text extraction, QR code decoding, PDF URI link annotations, and offline Tesseract OCR (`eng`/`nld`/`deu`) fallback on scanned/image-only pages (up to `MAX_OCR_PAGES = 2`, capped at `MAX_OCR_TEXT = 8_000` chars).
- **Images (`PNG`/`JPEG`):** QR code decoding and offline Tesseract OCR (`eng`/`nld`/`deu`, downscaled to `MAX_OCR_EDGE = 2400` px, capped at `MAX_OCR_TEXT = 8_000` chars and `OCR_TIMEOUT_S = 3` s, piped via `stdin`/`stdout` with `OMP_THREAD_LIMIT=1` and `RLIMIT_FSIZE = 0` — zero temporary files).
- **Office Open XML (`docx`/`xlsx`/`pptx`):** text extraction plus `.rels` relationship inspection separating remote external templates (`active_content` hard floor) from external hyperlinks (`external_resource` + `link_hosts`), bounded at `MAX_XML_NODES = 10_000`.
- **Vector & calendar files (`.svg`, `.ics`):** static extraction of `.svg` `<script>` / event-handler / `<foreignObject>` / external links (bounded at `MAX_XML_NODES = 10_000`) and `.ics` external URLs.

Legacy binary Office formats (`.doc`/`.xls`/`.ppt`), dynamic macro/binary execution, and encrypted payloads are intentionally not parsed. Extracted IBANs (including those recovered via offline OCR) use the same ISO 7064 mod-97 checksum validation and mailbox/sender-specific explicitly verified payment anchors; passive observations never create anchors. Payment floors and escalation rules remain unchanged, including flag-in-place protection when the LLM classifies an email as `safe`.

### AppArmor & Unprivileged User Namespaces (Ubuntu 24.04+)

On hosts with `kernel.apparmor_restrict_unprivileged_userns=1` (default on Ubuntu 24.04+), Docker's `apparmor=docker-default` profile blocks `bubblewrap` (`bwrap --unshare-all`) from creating its inner unprivileged user/mount namespace, causing the extractor healthcheck to fail or return `sandbox_failed`. Always verify the actual host LSM/seccomp boundary rather than assuming `apparmor=docker-default` permits nested `bwrap`; see [`docs/getting-started.md`](getting-started.md) for the scoped `compose.attachments-apparmor.yaml` override (which keeps `no-new-privileges:true`, custom `seccomp`, `cap_drop: [ALL]`, `read_only: true`, and `network_mode: none` enforced).

### Integrity Attestation (Optional `--profile operator`)

In attested operator deployments (`dokimasia.integrity`), the extractor is attested as a separate optional image built with `EXTRACTOR_SOURCE_SHA` derived from the 6 registered extractor modules (`__init__.py`, `bills.py`, `attachment_text.py`, `attachment_channel.py`, `attachment_server.py`, `attachment_worker.py`). It becomes mandatory in integrity checks whenever any daemon sets `DOKIMASIA_ATTACHMENT_EXTRACTION=1`. Source hashes must match the baked label, runtime must be healthy with zero restarts, sandbox boundaries must remain intact, and the IPC channel must stay `tmpfs`-only. Missing, drifted, or weakened extractors fail closed (red).

## Retention & Rollback

No raw attachment bytes, extracted attachment text, raw OCR text, or attachment-only raw IBANs are persisted to PostgreSQL (`durable_payment()` strips attachment IBANs, amounts, and due dates). Any bounded `ocr_text_excerpt` (max `4_000` chars) returned in `findings` is strictly transient in-memory for Phase-1 signal/TOAD inspection and is never persisted to PostgreSQL or logs. Only minimal metadata (source, hash, index, status, and payment-deviation/link-host evidence) follows standard incident retention.

To disable extraction safely:
1. Set `attachment_extractor = false` in `config/instance.toml` (and unset `DOKIMASIA_ATTACHMENT_EXTRACTION` / stop passing `--profile attachments`), then recreate the daemon container (`docker compose up -d`).
2. Stop and remove `attachment-extractor` only after daemons stop referencing the channel (`docker compose --profile attachments stop attachment-extractor`).
3. In attested operator rollouts, any safety-supervisor rollback intentionally recreates the base stack without the attachments overlay; re-enabling extraction always requires an explicit opt-in rollout and post-cutover verification. Never restore a live database, cursors, `RED` state, or alert watermarks from backup to disable extraction.

## Test Verification

Unit and sandbox integration tests cover the extractor boundary in [`tests/test_attachment_channel.py`](../tests/test_attachment_channel.py), [`tests/test_attachment_payment.py`](../tests/test_attachment_payment.py), [`tests/test_attachment_deep_sandbox.py`](../tests/test_attachment_deep_sandbox.py), [`tests/test_attachment_ocr.py`](../tests/test_attachment_ocr.py), and [`tests/test_extractor_integrity.py`](../tests/test_extractor_integrity.py). End-to-end two-container verification with synthetic MIME fixtures validates PDF-only new IBAN detection (review + escalation) and plain-PDF no-raise behavior without touching live mailboxes.
