# Container, Database, Egress & Host Isolation (`v2026.12.20` / Compose Schema 2)

Starting with **v2026.12.20** (Compose Schema 2), PostgreSQL roles, network boundaries, syscall filters, and a separate Docker controller strictly limit what each container can read or run.

---

## 1. Service & Authority Matrix

| Service | Network Access | PostgreSQL Login | Secrets Held | Docker Socket | Seccomp |
|---|---|---|---|---|---|
| **`dokimasia`** *(or `dokimasia-<label>`)* | `db_worker_net` + `egress_net` | `dokimasia_worker` *(or `dokimasia_mb_<slug>` with PG17 RLS)* | Own mailbox IMAP + LLM keys only (incl. `ANTHROPIC_API_KEY`) | **None** | `deploy/seccomp-app.json` |
| **`ops`** | `db_worker_net` + `egress_net` | `dokimasia_ops` | **Zero IMAP**, LLM/embeddings + notify only | **None** | `deploy/seccomp-app.json` |
| **`portal`** | `db_portal_net` + `status_net` + `portal_ingress` | `dokimasia_cards` (views + RPCs only) | Portal session & card signing keys only | **None** | `deploy/seccomp-app.json` |
| **`watchdog`** *(`operator`)* | `db_worker_net` + `egress_net` | `dokimasia_monitor` (read-only) | Notify credentials only | **None** | `deploy/seccomp-app.json` |
| **`status`** *(`operator`)* | `status_net` | **None** *(reads read-only state/admin-pub volumes)* | **None** | **None** | `deploy/seccomp-app.json` |
| **`egress-proxy`** | `egress_net` + `worker_egress` | **None** | Per-role proxy auth tokens only | **None** | `deploy/seccomp-app.json` |
| **`attachment-extractor`** *(`attachments`)* | `network_mode: none` | **None** | **None** | **None** | `deploy/seccomp-extractor.json` |
| **`migrate`** *(one-shot)* | `db_worker_net` | Owner (`dokimasia`) during migration only | **Zero IMAP / LLM / portal secrets** | **None** | `deploy/seccomp-app.json` |
| **`admin`** *(`operator` or `compose.auto-update.yaml`)* | `egress_net` | **None** | **Zero IMAP / LLM / DB / portal / notify secrets** | `/var/run/docker.sock` *(host-root equivalent)* | `deploy/seccomp-app.json` |

> **Residual authority note:** When `--profile operator` or `deploy/compose.auto-update.yaml` is enabled, `admin` (and its detached update executor) mounts `/var/run/docker.sock`, which is host-root equivalent despite holding zero app secrets. Default `compose.yaml` (and socketless `mode = "notify_only"`) never mounts `/var/run/docker.sock`.

---

## 2. Zero Owner Credentials & Least-Privilege PostgreSQL Roles

- **No owner passwords in runtime containers:** `PGPASSWORD`, `POSTGRES_PASSWORD`, and owner `DOKIMASIA_DSN` values go only to `postgres` and the one-shot `migrate` job (`deploy/env/*` + `dokimasia/service_env.py`). `service_env.validate_rendered()` and `migrate --verify-logins` fail closed if any runtime service references an owner role.
- **Scoped runtime roles (`025`–`036`):**
  - `dokimasia_worker` / `dokimasia_mb_<slug>` (isolated per-mailbox mode): scoped mail, baseline, decision, non-proof `profile_manual_portal` reads (`029`), opt-in live-relation access (`029`, `031`), durable quarantine flag/label retry queue (`032`), and read-only `public_threat_url_hash` (`035`). `028-mailbox-rls-isolation.sql`, `030-mailbox-recipients-and-campaigns.sql`, and `032-quarantine-mark-queue.sql` enforce PostgreSQL 17 **`RESTRICTIVE` Row-Level Security** bound to `session_user` via `STABLE` lookup so Mailbox A cannot read or mutate Mailbox B's mail, recipients, contacts, decisions, quarantine marks, relation corpus, or notice batches.
  - `dokimasia_ops`: scheduled digest, feed (incl. `public_threat_url_hash` RW in `035`), calibration, and cleanup jobs with **zero IMAP credentials** and zero direct mailbox writes.
  - `dokimasia_monitor`: read-only health views for `watchdog`.
  - `dokimasia_cards`: portal security-barrier and narrow performance views (`036`: `portal_mail_stream_light`, `portal_investigator_outcomes`, `portal_mail_ocr_events`, `portal_mail_signals_light`, plus recreated `flag_dashboard` with `security_barrier = true`) and guarded decision/recovery RPCs; zero access to `public_threat_url_hash`.
  - `dokimasia_backup`: isolated `BYPASSRLS` read-only role used solely by `dokimasia.backup_job` into a private `0700` volume (`dokimasia_admin_backups`), verified via `scripts/dokimasia-restore-verify.py` (includes `SELECT` on `035`/`036` tables/views).

---

## 3. IMAP-Free `ops` & Per-Mailbox Container Isolation

- **IMAP-free `ops`:** Hourly `baseline`, 15-minute `profile-backfill`, and (when `operator_integrity = true`) periodic read-only `EXAMINE` moved-message review verification (`review_verify:<mailbox>` in RLS-scoped `dokimasia.meta`) run inside each mailbox worker (`dokimasia/worker_jobs.py`), keeping one writer per mailbox and removing all IMAP secrets and mailbox configs from `ops`. Docker-side integrity and deploy-watch observations for `operator_integrity = true` run inside the secret-free `admin` controller and publish read-only snapshots (`/admin-pub/admin-integrity.json`, `/admin-pub/admin-deploy-watch.json`) consumed by socketless `ops`, `status`, and `portal`.
- **Isolated custom pack mounts (`config/custom/`):** Custom `[brands].custom_file` and `[detection_packs].custom_{saas,tactic,taxonomy}_file` files live under `config/custom/` and are referenced with portable container paths (`/config/custom/...`) or config-relative paths (`custom/...`). Standard Compose mounts `./config/custom:/config/custom:ro` on `dokimasia` and `admin` only (`ops`, `portal`, `watchdog`, `status`, and `egress-proxy` never receive pack mounts). In per-mailbox container isolation, each `dokimasia-<label>` worker mounts only its own effective pack files, with strict validation rejecting host-absolute paths, traversal, symlinks, hidden files, `mailboxes/`, and reserved config files.
- **Opt-in per-mailbox containers:** Multi-mailbox hosts can run one isolated container, state volume, and `dokimasia_mb_<slug>` login per mailbox:
  ```bash
  python3 -m dokimasia.compose_isolation generate --write-env
  python3 scripts/dokimasia-upgrade-host.py --apply -f compose.yaml -f compose.isolated.yaml
  ```
  Include any existing `-f` overrides and `--profile` flags. The helper checks each isolated login and confirms the old shared worker stopped before starting isolated workers. Revoke a removed mailbox's DB login with:
  ```bash
  docker compose run --rm --no-deps migrate --revoke-mailbox <label>
  ```

---

## 4. Two-Path Egress Proxy & Bounded Local DNS

Runtime services sit on internal `egress_net` with no direct internet or LAN route. Permitted outbound traffic flows through `egress-proxy` (non-root, read-only, `cap_drop: [ALL]`, no host ports):

1. **Path A — Per-role static allowlist proxy (`:3128` worker, `:3129` ops, `:3130` watchdog, `:3131` admin):**
   - Authenticated per role via `DOKIMASIA_EGRESS_TOKEN_<ROLE>`.
   - Allowlist generated into `config/.egress-allowlist.json` from `config/instance.toml` and `config/mailboxes/*.toml` (IMAP for `worker` only; configured LLM/embedding/web-search/VT/crt.sh/IANA/alerts/feeds/OCI registries).
   - Configured LAN endpoints (e.g., local Ollama or LAN IMAP) are permitted via `allow_private = true`; loopback (`127.0.0.0/8`, `::1`), cloud metadata (`169.254.169.254`), and unallowlisted hosts are blocked (`403`).
   - Supports optional corporate proxy chaining via `DOKIMASIA_UPSTREAM_PROXY` (configured LAN targets bypass it automatically).
2. **Path B — Worker-only `GET`-only broker (`POST /fetch/public-get`):**
   - Serves dynamic public lookups (`sender_website` IBAN checks and RFC 9224 IANA RDAP lookups + bounded same-domain redirects/referrals) without allowing wildcard HTTPS `CONNECT`.
   - Enforces HTTPS port 443, zero query strings, public unicast IP pinning on every hop against DNS rebinding, and per-mailbox rate limits.
3. **Bounded UDP + TCP local DNS forwarder (`:5353`, zero DoH):**
   - Uses your host/LAN `/etc/resolv.conf` resolvers without DNS-over-HTTPS.
   - Permits `A`, `AAAA`, `TXT`, `MX`, `NS`, `CNAME`, `SOA`, `CAA` only, refuses `ANY`/`AXFR`/`IXFR`/`NULL`/`PTR`, verifies transaction IDs, falls back to TCP on `TC=1`, and rate-limits per client.

### Verifying provider connectivity after config changes

1. Configure provider hostnames and ports (use a routable LAN IP or Compose service name for local models — `127.0.0.1` inside a container points to itself).
2. Regenerate the policy and recreate `egress-proxy` plus affected services (the proxy loads `config/.egress-allowlist.json` at startup):
   ```bash
   python3 -m dokimasia.service_env
   docker compose up -d egress-proxy dokimasia ops
   ```
3. Check `docker compose logs --since 30m egress-proxy` for `egress failure` notices (rate-limited, never exposes URLs or credentials), and verify actual triage, investigation, DNS, and RDAP results with synthetic test messages.

---

## 5. Multi-Arch Seccomp & Extractor Fairness

- **Default-on `deploy/seccomp-app.json`:** Enforced across all 8 runtime services and per-mailbox workers on `linux/amd64` and `linux/arm64` (blocks `ptrace`, `mount`, `bpf`, `io_uring_*`, `setns`/`unshare`, `CLONE_NEW*`, `memfd_*`, exotic sockets, etc.; returns `ENOSYS` on `clone3`). Set `DOKIMASIA_APP_SECCOMP=unconfined` in `.env` only if an unusual kernel requires it.
- **Extractor probe & fairness isolation (`dokimasia/attachment_server.py`):** Health probes use dedicated `probe_slots` independent of `work_slots` (3), keeping healthchecks `< 200ms` under 100% PDF/OCR load, while header-first per-mailbox admission caps (`max_per_mailbox = 2`, round-robin turns) stop one busy mailbox from starving others.

---

## 6. Complete Signed Mailbox Recovery

- Resuming a mailbox paused on uncertain IMAP receipts displays **every** unacknowledged action (ID, operation, timestamp, reason, checklist) under `MANAGE_WRITES`, strict `Origin`, and CSRF protection.
- Confirmation uses a compact, expiring HMAC token bound to principal, mailbox, policy generation, and exact action IDs/states, rechecked atomically under the mailbox lock.
- Original `profile_action_receipt` rows remain immutable; resolutions record in `profile_action_receipt_resolution` (`024`) with no automatic retry or undo. Large action sets use the zero-argv CLI:
  ```bash
  python3 -m dokimasia.profile_actions recovery-review --mailbox <addr> --out-manifest /tmp/recovery.json
  python3 -m dokimasia.profile_actions resume --mailbox <addr> --review-manifest /tmp/recovery.json --confirm-stdin
  ```
