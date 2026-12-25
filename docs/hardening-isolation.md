# Container, Database, Egress & Host Isolation (`v2026.12.20` / Compose Schema 2)

Starting with **v2026.12.20** (Compose Schema 2), PostgreSQL roles, network policy, kernel filters and separate Docker administration limit the privileges of each service. The network policy controls destinations. Application credentials and mailbox isolation remain separate controls.

---

## 1. Service & Authority Matrix

| Service | Network Access | PostgreSQL Login | IMAP / LLM / Portal Secrets | Docker Socket | Seccomp Profile |
|---|---|---|---|---|---|
| **`dokimasia`** *(or `dokimasia-<label>`)* | `db_worker_net` + `egress_net` (internal) | `dokimasia_worker` *(or `dokimasia_mb_<slug>` with PG17 `RESTRICTIVE` RLS)* | Own mailbox IMAP + LLM keys only | **None** | `deploy/seccomp-app.json` |
| **`ops`** | `db_worker_net` + `egress_net` (internal) | `dokimasia_ops` (no IMAP, no owner) | **Zero IMAP**, LLM/embeddings + notify only | **None** | `deploy/seccomp-app.json` |
| **`portal`** | `db_portal_net` + `status_net` + `portal_ingress` | `dokimasia_cards` (views + RPCs only) | Portal session & card signing keys only | **None** | `deploy/seccomp-app.json` |
| **`watchdog`** *(operator profile)* | `db_worker_net` + `egress_net` (internal) | `dokimasia_monitor` (read-only) | Notify credentials only | **None** | `deploy/seccomp-app.json` |
| **`status`** *(operator profile)* | `status_net` (internal) | **None** *(reads read-only state/admin-pub volumes)* | **None** | **None** | `deploy/seccomp-app.json` |
| **`egress-proxy`** | `egress_net` (internal) + `worker_egress` (outbound) | **None** | Per-role proxy auth tokens only | **None** | `deploy/seccomp-app.json` |
| **`attachment-extractor`** *(attachments profile)* | `network_mode: none` | **None** | **None** | **None** | `deploy/seccomp-extractor.json` |
| **`migrate`** *(one-shot)* | `db_worker_net` | Owner (`dokimasia`) during migration only | **Zero IMAP / LLM / portal secrets** | **None** | `deploy/seccomp-app.json` |
| **`admin`** *(opt-in: `operator` profile or `deploy/compose.auto-update.yaml`)* | `egress_net` (internal) | **None** | **Zero IMAP / LLM / DB / portal / notify secrets** | `/var/run/docker.sock` *(host-root equivalent)* | `deploy/seccomp-app.json` |

> **Honest residual authority note:** Whenever `--profile operator` or `deploy/compose.auto-update.yaml` is active, the single Compose-managed `admin` container (and its detached update executor) mounts `/var/run/docker.sock`, which is host-root equivalent even though `admin` receives zero application secrets. Deployments requiring zero Docker socket access anywhere stay on default `compose.yaml` (updates disabled or socketless `mode = "notify_only"`).

---

## 2. Zero Owner Credentials & Least-Privilege PostgreSQL Roles

- **Runtime services never receive owner credentials:** `PGPASSWORD`, `POSTGRES_PASSWORD`, and owner `DOKIMASIA_DSN` values are projected exclusively to `postgres` and the one-shot `migrate` job (`deploy/env/*` + `dokimasia/service_env.py`). `service_env.validate_rendered()` and `migrate --verify-logins` fail closed if any runtime service references an owner role or custom owner DSN.
- **Scoped task-justified roles (`025`–`031`):**
  - `dokimasia_worker` (default quickstart) / `dokimasia_mb_<slug>` (isolated per-mailbox mode, inheriting `dokimasia_mailbox_worker_base`): scoped mail, baseline, decision, review-feedback (`profile_manual_portal` non-proof columns only, `029`), and opt-in live-relation access (with shared `lane='live'` provider budget and parent-FK RLS on `relation_corpus_v2`, `029`); `028-mailbox-rls-isolation.sql` enforces PostgreSQL 17 **`RESTRICTIVE` Row-Level Security** bound to `session_user` via `STABLE` lookup (never `IMMUTABLE`, never trusting mutable `current_user` inside `SECURITY DEFINER`), preventing Mailbox A from reading or mutating Mailbox B's mail, history, contacts, decisions, relation corpus, or notice batches.
  - `dokimasia_ops`: scheduled digest/telemetry/feed/cleanup jobs with **zero IMAP credentials** and zero direct mailbox writes.
  - `dokimasia_monitor`: read-only health/monitoring views for `watchdog`.
  - `dokimasia_cards`: portal security-barrier views and narrowly scoped decision/recovery RPCs.
  - `dokimasia_backup`: isolated `BYPASSRLS` read-only role used exclusively by one-shot `dokimasia.backup_job` dumps into `dokimasia_admin_backups` (`0700` private volume invisible to runtime services) and verified via `scripts/dokimasia-restore-verify.py`.

---

## 3. IMAP-Free `ops` & Per-Mailbox Container Isolation

- **Option B (IMAP-free `ops`):** Hourly `baseline`, 15-minute `profile-backfill`, and (when `operator_integrity = true`) periodic read-only `EXAMINE` moved-message review verification (`review_verify:<mailbox>` in RLS-scoped `dokimasia.meta`) execute inside each mailbox worker (`dokimasia/worker_jobs.py`), preserving one writer per mailbox while removing all IMAP passwords and `config/mailboxes/*.toml` mounts from `ops`. Docker-side integrity and deploy-watch observations for `operator_integrity = true` run inside the secret-free `admin` controller and publish read-only snapshots (`/admin-pub/admin-integrity.json`, `/admin-pub/admin-deploy-watch.json`) consumed by socketless `ops`, `status`, and `portal`.
- **Opt-in per-mailbox Compose isolation:** For multi-mailbox installations that want container-level secret, volume, and RLS isolation between mailboxes:
  ```bash
  python3 -m dokimasia.compose_isolation generate --write-env
  python3 scripts/dokimasia-upgrade-host.py --apply -f compose.yaml -f compose.isolated.yaml
  ```
  - Include any existing override files and profiles during cutover. The helper checks each login against its expected mailbox and confirms the old shared worker has stopped before starting isolated workers. A profile change alone leaves existing containers running.
  - Generates `compose.isolated.yaml` with one hardened `dokimasia-<label>` container per mailbox (dedicated `dokimasia_mb_<slug>` DB login, single mounted `<mailbox>.toml`, own `dokimasia_state_<slug>` state volume, own `.service-env/dokimasia-<label>` projection, and `deploy/seccomp-app.json`).
  - To revoke a mailbox role cleanly when removing a mailbox:
    ```bash
    docker compose run --rm --no-deps migrate --revoke-mailbox <label>
    ```

---

## 4. Default-On Two-Path Egress Proxy & Bounded Local DNS Forwarder

The worker, ops, watchdog and admin services run on an **`internal: true` Docker network (`egress_net`)** with zero direct internet or LAN route. All permitted outbound connections traverse `egress-proxy` (non-root, read-only, `cap_drop: [ALL]`, zero published host ports):

1. **Path A — Per-role static allowlist proxy:**
   - Dedicated authenticated listeners per role (`:3128` worker, `:3129` ops, `:3130` watchdog, `:3131` admin), each requiring its own per-role `DOKIMASIA_EGRESS_TOKEN_<ROLE>`.
   - Allowlist derived automatically into non-secret `config/.egress-allowlist.json` from `config/instance.toml` + `config/mailboxes/*.toml` (IMAP hosts for `worker` only; LLM/Ollama/DeepInfra/VirusTotal/crt.sh/IANA for `worker`; notifications/public threat feeds for `ops`/`watchdog`; OCI registries for `admin`, plus `ops` only in `notify_only` mode).
   - Configured LAN endpoints (e.g., local Ollama `http://192.168.x.x:11434` or LAN IMAP) are automatically permitted with `allow_private = true` (while loopback `127.0.0.0/8`/`::1` and cloud metadata `169.254.169.254` remain unconditionally blocked). Unallowlisted RFC1918/LAN/internet hosts return `403`.
   - Plain-HTTP forwarding (for local LAN Ollama) enforces strict RFC 7230 headers, rejects duplicate `Content-Length`/`Transfer-Encoding`, canonicalizes `Host:`, and strips `X-Dokimasia-Egress-Token` and hop-by-hop headers.
   - Optional corporate proxy chaining via `DOKIMASIA_UPSTREAM_PROXY` in `.env` (configured LAN targets automatically bypass the upstream proxy).
2. **Path B — Worker-only `GET`-only broker (`POST /fetch/public-get`):**
   - Handles dynamic public lookups (`sender_website` IBAN verification and RFC 9224 IANA RDAP lookups) without ever granting wildcard HTTPS `CONNECT`.
   - Enforces HTTPS-only port 443, zero query strings, canonical paths (`sender_website`) or exact IANA bootstrap / `rdap.org` URLs (`rdap`), strictly public unicast IP pinning (blocking private, loopback, ULA, IPv4-mapped, 6to4/Teredo private, and mixed public/private DNS rebinding), bounded redirects, response size limits, and per-mailbox + global rate limits.
3. **Bounded UDP + TCP Local DNS Forwarder (`:5353`, zero DoH):**
   - Respects your host/LAN `/etc/resolv.conf` upstream DNS resolvers without using DNS-over-HTTPS.
   - Allows only `A`, `AAAA`, `TXT`, `MX`, `NS`, `CNAME`, `SOA`, `CAA` queries (`IN` class, `OPCODE=0`, `QDCOUNT=1`), refuses `ANY`/`AXFR`/`IXFR`/`NULL`/`PTR` (`RCODE=5`), verifies upstream transaction IDs, automatically falls back to TCP on `TC=1` (large SPF/DKIM TXT records), and rate-limits per client.

### Checking that sensors can reach their providers

Configure the provider hostname and port, including the scheme for HTTP APIs. Use a routable LAN address or service DNS name for an internal model. Loopback inside a container refers to that container. Generate the policy again after changing providers, review the role entries in `config/.egress-allowlist.json`, then recreate the affected services and proxy. The proxy loads the policy at startup.

- The proxy resolves hostnames on each new direct connection. It validates the answers and tries alternate addresses across address families within a limited time. It keeps the original TLS name and never replays a submitted request. A configured corporate proxy resolves static public hosts when handling their CONNECT requests.
- RDAP starts at the bundled registry endpoint or the bootstrap fallback. Up to five redirects or typed RDAP referrals can reach other public providers for the same domain. Each hop gets fresh address checks. A registrar's missing entry after registry confirmation does not mean the domain is unregistered.
- Review `docker compose logs --since 30m egress-proxy` for `egress failure`. Warnings identify the role, channel and reason without disclosing mailbox names, URLs or credentials. Repeated warnings for the same category are limited to one per minute. A healthy proxy alone cannot confirm provider availability, valid API keys or model responses.
- After changing a provider, use synthetic input to check actual classifier and investigation results, DNS, domain age and any enabled search, reputation and embedding jobs. Check both shared and isolated workers. A timeout or unavailable result means evidence is missing.
- For a new integration, add its effective endpoint and required credentials to the relevant role projection, including any client subprocess. Cover successful requests and denied destinations with local fixtures before enabling it. An unrelated public domain never becomes reachable solely because a provider mentioned it.

---

## 5. Multi-Arch Application Seccomp & Extractor Fairness

- **Default-on `deploy/seccomp-app.json`:** Applied to all 8 runtime services (`migrate`, `egress-proxy`, `dokimasia`, `ops`, `portal`, `admin`, `watchdog`, `status`) and generated `dokimasia-<label>` workers on both `linux/amd64` and `linux/arm64`.
  - Default-deny (`SCMP_ACT_ERRNO`, `EPERM`), zero cap-gated rules, blocks `ptrace`, `process_vm_*`, `mount`/`umount2`, `bpf`, `kexec_load*`, `perf_event_open`, `userfaultfd`, `keyctl`/`add_key`/`request_key`, kernel modules, `setns`/`unshare`/`pivot_root`/`chroot`, `io_uring_*`, `open_by_handle_at`, `modify_ldt`, `syslog`, `kcmp`, `socketcall`, `memfd_create`, `memfd_secret`, `execveat`, and all exotic socket families (permits only `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`).
  - Blocks all `CLONE_NEW*` flags via `SCMP_CMP_MASKED_EQ` on `clone` and returns `ENOSYS` (38) on `clone3` for clean glibc 2.34+ fallback.
  - **Escape hatch:** Set `DOKIMASIA_APP_SECCOMP=unconfined` in `.env` if an unusual kernel requires disabling the app seccomp profile (preserved automatically across auto-updates).
- **Extractor probe reservation & per-mailbox fairness (`dokimasia/attachment_server.py`):**
  - Health probes (`len(data) == 0`) use a dedicated `probe_slots` semaphore independent of `work_slots` (3), keeping healthchecks `< 200ms` even under 100% PDF/OCR saturation.
  - Header-first admission checks `max_per_mailbox = 2` (of 3 `work_slots`, plus per-PID anti-spoof cap in shared PID namespaces) before reading multi-MB payloads, fast-failing excess work with fail-closed `status: "busy"` and using round-robin turn selection so one flooding mailbox cannot starve another.

---

## 6. Complete Signed Mailbox Recovery

- Resuming a mailbox paused on uncertain IMAP action receipts requires reviewing **every** unacknowledged action (ID, operation, timestamp, uncertainty reason, and verification checklist) under `MANAGE_WRITES`, strict `Origin`, and CSRF protection.
- Confirmations are bound via a compact, expiring HMAC review token to the principal, mailbox, policy generation, and exact set of action IDs and receipt states, rechecked atomically under the mailbox lock.
- Original `profile_action_receipt` rows are immutable; acknowledgements are recorded in `profile_action_receipt_resolution` (`024`) alongside a separate audit record, with zero retry or undo of past moves.
- For mailboxes exceeding the portal's compact single-page confirmation threshold, use the separately authorized zero-argv operator CLI fallback (`python3 -m dokimasia.profile_actions recovery-review --mailbox <addr> --out-manifest /tmp/recovery.json` followed by `python3 -m dokimasia.profile_actions resume --mailbox <addr> --review-manifest /tmp/recovery.json --confirm-stdin`).
