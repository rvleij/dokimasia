# Attachment Extraction Sandbox — Explicit Activation

Attachment inspection is inert by default. Only setting `DOKIMASIA_ATTACHMENT_EXTRACTION=1` opts in to external attachment extraction. When unset or set to any other value (`0`, `true`, `yes`), attachment scanning stays disabled (`status=disabled`) without decoding payloads, contacting the extractor container, or falling back to in-process parsing. Email-body payment checks remain active either way.

## Activation

In the standard Docker Compose stack ([`compose.yaml`](../compose.yaml)), the offline extractor runs under the optional `attachments` profile (`--profile attachments`) communicating over a volatile `tmpfs` channel (`attachment-channel`):

```bash
# Set [features].attachment_extractor = true in config/instance.toml, then:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

Running `docker compose up -d` alone does **not** enable attachment extraction. Never reset operator alert states, watermarks, or historical rows to enable or disable extraction.

*(For attested operator deployments enabling the attachment overlay in [`deploy/release-overlays.json`](../deploy/release-overlays.json), see [`docs/deployment-integrity-operations.md`](deployment-integrity-operations.md) and [`docs/updating.md`](updating.md).)*

## Security Boundary & Supported Formats

Mailbox workers keep standard non-root, capability-dropped isolation. Only the dedicated `attachment-extractor` container uses the custom minimal seccomp profile ([`deploy/seccomp-extractor.json`](../deploy/seccomp-extractor.json)) needed to run inner `bubblewrap` sandboxes. Both the container and the inner sandbox are strictly offline (`network_mode: none`), read-only, non-root (`10001:10001`), capability-dropped (`cap_drop: [ALL]`), and strictly bounded on CPU, memory (`512m`), process count (`pids_limit: 32`), open files (`nofile: 64`), output size, and IPC message framing — with zero host credentials, Docker socket, IMAP passwords, or database access.

No in-process parsing fallback exists. If the extractor fails, times out (reporting `timeout` / `ocr_timeout`), or hits the 35-second per-message extraction budget (`budget_exceeded`), Dokimasia records an explicit incomplete-coverage gap rather than treating the attachment as clean.

Supported inspection inside the offline sandbox:
- **PDF (`pymupdf-lite 2.3` / bundled `MuPDF 1.28.7`):** active-content structural checks, visible text extraction (bounded excerpts up to 2,000 characters are shared transiently in memory with `[llm]` / `[investigator_llm]` by default; opt out via `[llm].share_pdf_text = false` or `DOKIMASIA_SHARE_PDF_TEXT=0`), QR code decoding, URI link annotations, and offline Tesseract OCR (`eng+nld+deu+fra` by default, optionally tuned via `DOKIMASIA_OCR_LANGS`) on scanned/image-only PDF pages (up to 2 pages, capped at 8,000 characters, 12 seconds per OCR page, and 15 seconds total OCR per document).
- **Images (`PNG`/`JPEG`):** QR code decoding and offline Tesseract OCR (`eng+nld+deu+fra` by default or `DOKIMASIA_OCR_LANGS`, smoothly downscaled to 2,000 px longest edge, capped at 8,000 characters and a 12-second OCR timeout inside an 18-second sandbox / 25-second channel deadline with zero temporary disk writes).
- **Office Open XML (`docx`/`xlsx`/`pptx`):** local text extraction for deterministic checks (raw Office document text is never sent to AI models) plus relationship inspection separating remote external templates (non-lowerable active content warning) from external hyperlinks, bounded at 10,000 XML nodes.
- **Vector & calendar files (`.svg`, `.ics`):** static detection of `<script>`, inline event handlers, `<foreignObject>`, and external links in SVGs (up to 10,000 XML nodes), plus external URL extraction from `.ics` calendar invites.

Legacy binary Office formats (`.doc`/`.xls`/`.ppt`), dynamic VM execution, and encrypted payloads are not parsed. Unsupported attachments are split in `dokimasia/attachment_channel.py` into **benign unsupported buckets** (`signature`, `image`, `audio_video`, `text`, `other` — e.g., `.p7s`, `.gif`, `.wav`, `.csv`, `.xml`, which do not block payment/lowering checks or appear as diagnostics coverage gaps) and **blocking unsupported buckets** (`archive`, `office`, `message`, `risky` — plus missing/unknown `mime_bucket`, fail-closed); see [`docs/decision-flow.md`](decision-flow.md#attachment-coverage-buckets-dokimasiaattachment_channelpy). IBANs extracted from attachments or OCR pass the same checksum and verified-sender-anchor rules as body IBANs, never creating automatic trust anchors passively.

### Extraction limits

The [attachment reader](../dokimasia/attachment_text.py) applies these limits automatically when extraction is enabled. Existing installations keep their activation settings.

| Scope | Limit |
|---|---|
| Input per extraction pass | 4 MiB per file and 8 MiB total across documents, MIME images and embedded HTML images |
| Item counts | Up to eight documents and eight images, including up to four HTML data images within the image count |
| Inline image discovery | 10 MiB of decoded HTML across body parts, with image deduplication |
| Time | 35 seconds shared across the pass. Each socket request has at most 25 seconds or the remaining time. The sandbox allows 18 seconds |
| Office Open XML | Up to 1,000 archive entries, 16 MiB declared expanded size in total, 2 MiB per entry and 10,000 inspected XML nodes per file |
| Extractor response | 650,000 bytes per result, with status, text, host lists and active content findings validated at the worker and socket boundaries |

When time or space runs out, Dokimasia keeps findings already collected. Check **Inspection coverage** in the message details for limits or incomplete attachment inspection. Review affected documents through your usual independent verification process. If many ordinary documents show gaps, check extractor health and verify that the worker and extractor are on the same release. A disabled label records the configured choice.

### AppArmor & Unprivileged User Namespaces (Ubuntu 24.04+)

On Linux hosts with `kernel.apparmor_restrict_unprivileged_userns=1` (default on Ubuntu 24.04+), Docker's default `apparmor=docker-default` policy blocks `bubblewrap` (`bwrap --unshare-all`) from creating its inner unprivileged namespace, causing extractor healthchecks to fail or return sandbox errors. Verify host behavior directly rather than assuming nested `bwrap` works under defaults; see [`docs/getting-started.md`](getting-started.md) for the scoped `compose.attachments-apparmor.yaml` override (keeping `no-new-privileges:true`, custom seccomp, `cap_drop: [ALL]`, `read_only: true`, and `network_mode: none` enforced).

### Integrity Attestation (Optional `--profile operator`)

In attested operator setups, the extractor image carries a dedicated source digest across all registered extractor components and becomes mandatory whenever any mailbox worker sets `DOKIMASIA_ATTACHMENT_EXTRACTION=1`. Integrity checks fail closed (red) if the extractor is missing, drifted, restarted unexpectedly, or weakened.

When using `compose.attachments-apparmor.yaml` (`apparmor=unconfined`) or a dedicated custom AppArmor profile on Ubuntu 24.04+ / LXC hosts, explicitly opt in via `[features].extractor_apparmor = "unconfined"` (or your custom profile name) in `config/instance.toml` (or `DOKIMASIA_EXTRACTOR_APPARMOR` when omitted from `instance.toml`). `dokimasia.integrity` still verifies `no-new-privileges:true`, exact `deploy/seccomp-extractor.json`, `cap_drop: [ALL]`, `read_only: true`, volatile `tmpfs` channel, and `network_mode: none`.

## Data Retention & Rollback

Zero raw attachment bytes, extracted attachment text, raw OCR text, or raw attachment-only IBANs are saved in PostgreSQL. Any bounded visible native PDF text or OCR text excerpt passed to AI review stays strictly in memory and is never persisted to database tables, logs, alerts, or diagnostics (and Office raw document text is never sent to AI models). Only compact metadata (source, hash, inspection status, and payment/link-host signals) is retained alongside the incident record.

To disable attachment extraction cleanly:
1. Set `attachment_extractor = false` in `config/instance.toml` (and stop passing `DOKIMASIA_ATTACHMENT_EXTRACTION=1` / `--profile attachments`), then recreate the mail workers (`docker compose up -d`).
2. Stop `attachment-extractor` only after mail workers stop referencing it (`docker compose --profile attachments stop attachment-extractor`).
3. In attested rollouts, rollback cleanly returns to the previous image and attachment policy without modifying live database watermarks or restoring backups.

## Test Verification

Run `python3 -m unittest tests.test_extraction_budgets` for portable checks of limits and result validation. Run the following integration tests on Linux with the deployed extractor socket and client restrictions. Confirm that the relevant checks ran, since missing prerequisites can cause skips.

```bash
python3 -m unittest \
  tests/test_attachment_channel.py \
  tests/test_attachment_payment.py \
  tests/test_attachment_deep_sandbox.py \
  tests/test_attachment_ocr.py \
  tests/test_extractor_integrity.py
```
