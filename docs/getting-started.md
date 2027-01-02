# Getting Started & Installation

This guide gets a self-hosted [Dokimasia](https://dokimasia.dev) stack running with Docker Compose in about 5 minutes.

Dokimasia uses **PostgreSQL 17 + pgvector** (bundled in [`compose.yaml`](../compose.yaml)), pulls multi-arch (`linux/amd64` + `linux/arm64`) GHCR images by default, applies migrations automatically at startup, and supports **English** (`en`), **Dutch** (`nl`), **German** (`de`), and **French** (`fr`).

---

## Prerequisites

1. **Docker Engine + Docker Compose >= 2.24.0** (`docker compose version`).
2. **An IMAP mailbox** — standard IMAP (`Mailcow/Dovecot`, `Fastmail`, generic IMAP with an **IMAP-only app password**) or **Gmail / Google Workspace** (App Password). *(Outlook.com / Hotmail / Microsoft 365 requires OAuth2 and is not supported.)* See [**IMAP Provider Setup**](imap-providers.md).
3. **An LLM API key** — OpenAI-compatible (Ollama Cloud, OpenAI, OpenRouter, DeepInfra, or local Ollama/vLLM) or native **Anthropic Messages API** (`ANTHROPIC_API_KEY`). See [**LLM Models & Provider Guide**](llm-providers.md).

---

## Step 1: Clone the Repository

```bash
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
```

> **Security rule:** Never commit `.env`, `config/instance.toml`, or `config/mailboxes/`. Keep secrets in `.env` (`chmod 600`); TOML files accept only `*_env` or `*_file` references and reject inline secrets.

---

## Step 2: Generate Configuration & `.env`

### Guided Setup Wizard (Recommended)

Run the built-in wizard (Python 3.12+ or `dokimasia-init`) to generate `.env` (`chmod 600` with random DB passwords, runtime role passwords, egress tokens, portal keys, and `scrypt` login hash), `config/instance.toml`, and `config/mailboxes/primary.toml`:

```bash
# Generic / self-hosted IMAP:
python3 -m dokimasia.init_cli

# Or Gmail App Password preset:
python3 -m dokimasia.init_cli --provider gmail
```

*(No Python 3.12 on your host? Run the wizard via Docker:)*
```bash
docker run --rm -it --entrypoint python --user "$(id -u):$(id -g)" \
  -e PYTHONPATH=/app -v "$PWD:/work" -w /work \
  ghcr.io/rvleij/dokimasia:latest -m dokimasia.init_cli
```

Fill in your real `DOKIMASIA_IMAP_PW_PRIMARY` and your LLM API key (e.g. `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`) inside `.env`.

### Manual Setup (Alternative)

```bash
mkdir -p config/mailboxes && chmod 755 config config/mailboxes
cp .env.example .env && chmod 600 .env
cp config/instance.example.toml config/instance.toml && chmod 644 config/instance.toml
cp config/mailbox.example.toml config/mailboxes/primary.toml && chmod 644 config/mailboxes/primary.toml
```

Update all three files before starting:
1. **`.env`**: replace every placeholder (`POSTGRES_PASSWORD`/`PGPASSWORD`, `DOKIMASIA_{CARDS,WORKER,OPS,MONITOR,BACKUP}_PGPASSWORD`, `DOKIMASIA_CARD_SECRET`, `DOKIMASIA_PORTAL_SESSION_SECRET`, `DOKIMASIA_IMAP_PW_PRIMARY`, and your LLM key such as `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`), set `DOKIMASIA_EGRESS_TOKEN_{WORKER,OPS,WATCHDOG,ADMIN}` (`openssl rand -hex 24` each), and generate a colon-delimited `scrypt` hash for `DOKIMASIA_PORTAL_PW_ADMIN`:
   ```bash
   python3 -m dokimasia.decision_access --hash-password
   ```
2. **`config/instance.toml`**: set `[mailboxes.primary].address`, `[instance].timezone`, `[instance].language` (`en`, `nl`, `de`, or `fr`), and `[portal].auth_mode`. Add `"fr"` to `[brands].packs` to enable the regional French brand pack.
3. **`config/mailboxes/primary.toml`**: set `[imap].host`, `[imap].mailbox`, **`[imap].authserv_id`** (exact hostname before `;` in your provider's topmost `Authentication-Results` header), `[folders].spam` (`"auto"`, `"Spam"`, or `"Junk"`), and `[llm]`.

Then generate and verify the scoped service environment lists and egress allowlist (repeat this after any TOML `*_env` or provider URL change):

```bash
python3 -m dokimasia.service_env
docker compose config --format json | python3 -m dokimasia.service_env --check
```

For headless LAN/VPN access, see [**LAN / VPN Setup (`basic_session`)**](hosting-lan-session.md); for automatic HTTPS with zero open ports, see [**Tailscale Serve**](hosting-tailscale.md).

### Choosing LLM Models (Quick Tips)

| Setup | `[llm]` (Fast intake — 100% of mail) | `[investigator_llm]` (~5–15% uncertain slice) |
|---|---|---|
| **Two-tier cloud (Recommended)** | Fast non-reasoning model (`deepseek-v4.1-flash`, `gpt-4o-mini`) | Distinct reasoning family (`max_tokens = 0`, `temperature = "omit"`, `reasoning_effort = "medium"` or `"high"`) |
| **Simplest start** | One fast model | *(Omit — inherits `[llm]`)* |
| **100% local (zero egress)** | Local Ollama / vLLM 8B–14B | Local 24B–32B+ *(or omit)* |

Keep `[llm]` fast (set `reasoning_effort = "none"` or `"low"` on hybrid models so they don't default to heavy thinking) and set `max_tokens = 0` + `temperature = "omit"` on `[investigator_llm]`. For local Ollama, set `OLLAMA_API_KEY=ollama` in `.env`. See [**LLM Models & Provider Guide**](llm-providers.md).

---

## Step 3: Start Dokimasia

```bash
docker compose up -d
docker compose ps -a
```

*(To build locally from source instead of pulling GHCR images, add `-f compose.build.yaml --build`.)*

On startup, Docker Compose runs:
1. `postgres` (`pgvector/pgvector:0.8.7-pg17-trixie`).
2. `migrate` (one-shot): creates least-privilege database roles and applies SQL migrations (`001`–`036`).
3. `egress-proxy`: internal-network allowlist proxy, `GET`-only lookup broker, and bounded `:5353` DNS forwarder.
4. `dokimasia`: per-mailbox worker (live `< 2s` triage, 30-day catch-up, Investigator, `Sent` Watch, hourly `baseline`, 15-min `profile-backfill`).
5. `ops`: IMAP-free, socketless scheduler (digests, alerts, relation/tactic/intel/calibration jobs).
6. `portal`: read/decision web UI on `http://127.0.0.1:8793/` (`dokimasia_cards` role).

Verify portal health:

```bash
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
# Expected: ok
```

### Verify scheduled work

Confirm `migrate` exited `0`, `postgres` stayed healthy, and both worker jobs (`baseline`, `profile-backfill`) and `ops` jobs (`baseline-relation`, `digest`) report return code `0`:

```bash
docker compose exec -T dokimasia python - <<'PY'
import json
from pathlib import Path
jobs = json.loads(Path("/state/worker-scheduler.json").read_text())["jobs"]
for name in ("baseline", "profile-backfill"):
    job = jobs.get(name, {})
    print(name, job.get("returncode"), job.get("finished_at"), job.get("success_at"))
PY

docker compose exec -T ops python - <<'PY'
import json
from pathlib import Path
jobs = json.loads(Path("/state-ops/scheduler.json").read_text())["jobs"]
for name in ("baseline-relation", "digest"):
    job = jobs.get(name, {})
    print(name, job.get("returncode"), job.get("finished_at"), job.get("success_at"))
PY
```

Missing timestamps mean the first run hasn't finished yet (`digest` runs at or after `08:00` in your configured timezone). For failures, inspect `docker compose logs --tail=80 dokimasia ops egress-proxy` locally (keep logs private). If PostgreSQL restarted during initial setup, see [Interrupted PostgreSQL bootstrap](updating.md#interrupted-postgresql-bootstrap).

Open `http://127.0.0.1:8793/` in your browser (or via SSH port forward / Tailscale Serve):

<a href="images/portal-overview.png"><img src="images/portal-overview.png" width="480" alt="Dokimasia Portal Overview dashboard"></a>

### Initial Catch-Up & `[limits]`

Startup anchors at the inbox tip so new mail is protected immediately, then quietly triages up to `initial_triage_days = 30` / `initial_triage_max_mails = 500` newest-first with push alerts suppressed (set `initial_triage_days = 0` for live-only). If older mail remains, you can run scoped catch-up batches from **Overview** or **Senders & Learning**.

### Standard (`runtime`) vs. Attested (`attested`) Images

| Image (GHCR default) | Docker Hub mirror | Target | When to use |
|---|---|---|---|
| `ghcr.io/rvleij/dokimasia` | `rvleij/dokimasia` | `runtime` | **Default** (`migrate`, `egress-proxy`, `dokimasia`, `ops`, `portal`) |
| `ghcr.io/rvleij/dokimasia-extractor` | `rvleij/dokimasia-extractor` | `runtime` | **Optional attachment sandbox** (`--profile attachments`) |
| `ghcr.io/rvleij/dokimasia-attested` | `rvleij/dokimasia-attested` | `attested` | **`--profile operator`** (`admin`, `watchdog`, `status`) or attested fleets ([Release Playbook](release-playbook.md)) |
| `ghcr.io/rvleij/dokimasia-extractor-attested` | `rvleij/dokimasia-extractor-attested` | `attested` | Attested fleets with attachment extraction |

To use Docker Hub instead of GHCR, set `DOKIMASIA_IMAGE`, `DOKIMASIA_EXTRACTOR_IMAGE`, and `DOKIMASIA_OPERATOR_IMAGE` in `.env` (`docker.io/rvleij/...:latest`).

---

## Step 4: Multi-Mailbox Setup & Role Profiles

Add `[mailboxes.<label>]` sections in `config/instance.toml` with matching files in `config/mailboxes/`. Each mailbox gets its own isolated worker process, optional `alert_recipient`, portal scope, and `[mailbox_profile]` (`policy_preset = "strict_personal" | "balanced" | "business_ap" | "inbound_support"` and `role_description`).

For container-level secret, volume, and PostgreSQL 17 Row-Level Security isolation between mailboxes, generate per-mailbox services:

```bash
python3 -m dokimasia.compose_isolation generate --write-env
docker compose -f compose.yaml -f compose.isolated.yaml up -d
```

---

## Step 5: Optional Features

### Offline Attachment Sandbox (`--profile attachments`)

Inspect PDFs, QR codes, images via offline Tesseract OCR (`eng`/`nld`/`deu`/`fra`), `.svg`, `.ics`, and Office XML inside a `network_mode: none` + `bubblewrap` container:

```bash
# Set [features].attachment_extractor = true in config/instance.toml, then:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

> **Ubuntu 24.04+ (`AppArmor` + unprivileged userns):** Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`, which blocks `bubblewrap` under Docker's default AppArmor profile. If `attachment-extractor` reports `unhealthy`, add a local `compose.attachments-apparmor.yaml` keeping `no-new-privileges:true`, `seccomp=./deploy/seccomp-extractor.json`, `cap_drop: [ALL]`, `read_only: true`, and `network_mode: none`:
> ```yaml
> services:
>   attachment-extractor:
>     security_opt: !override
>       - no-new-privileges:true
>       - apparmor=unconfined
>       - seccomp=./deploy/seccomp-extractor.json
> ```
> Start with `DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose -f compose.yaml -f compose.attachments-apparmor.yaml --profile attachments up -d` (and set `[features].extractor_apparmor = "unconfined"` if using `--profile operator`). See [`docs/attachment-extraction.md`](attachment-extraction.md).

### Web Search & Website IBAN Verification

Enable `[features].web_verification = true` and `[web_search]` (`brave`, `searxng`, or `tavily`) in `config/instance.toml`, add any API key to `.env`, then update the service environment and recreate `egress-proxy` + `dokimasia`:

```toml
[features]
web_verification = true

[web_search]
provider = "brave"                 # "brave" | "searxng" | "tavily"
api_key_env = "BRAVE_SEARCH_API_KEY"
allow_canonical_domain_fetch = true
daily_budget_per_mailbox = 25
```

```bash
python3 -m dokimasia.service_env
docker compose up -d egress-proxy dokimasia
```

### Seed Public Scam Playbooks (Optional)

With `DOKIMASIA_RELATION_LIVE_KEY` (or `DEEPINFRA_API_KEY`) set in `.env` and `egress-proxy` updated via `service_env`:

List all packs you want to keep active in one command. For example, to enable the global, Dutch, and French playbooks together, run:

```bash
docker compose exec ops python scripts/seed_tactic_memory.py --packs global-en,nl,fr
```

### Custom Brand & Detection Packs (Optional)

Built-in brand packs (`global`, `nl`, `de`, `fr`) use the **Brand Packs v2** schema (`pack_version: 2`, `pack_type: "brands"`) separating exclusive sender `domains`, `shared_service_domains`, `shortener_domains`, risk `tier` (`critical`, `high`, `standard`), and built-in ICANN `.brand` TLDs (custom packs can never weaken built-in exclusive domains or assert arbitrary TLDs).

Place custom `[brands].custom_file` or `[detection_packs].custom_{saas,tactic,taxonomy}_file` packs under `config/custom/` and reference them with portable container paths (for example `/config/custom/brands-custom.toml`) or config-relative paths (`custom/brands-custom.toml`) rather than host-absolute paths. `config/custom/` is mounted read-only on `dokimasia` and `admin` only (and scoped per mailbox in `compose.isolated.yaml`). Starting in `v2026.12.25`, per-mailbox inline `[brands]` additions (`names`, `[brands.domains]`) inherit **additively** on top of `instance.toml`'s `[brands]` (`packs` and `custom_file`) by default (including isolated worker mounts); set `replace_instance_packs = true` in a mailbox TOML only if you explicitly want legacy replacement semantics.

### Push Notifications & A2A Agents

Configure `[notifications]` (`ntfy`, `webhook`, `telegram`, `matrix`) or `[features].a2a_agents = true` ([`docs/a2a-agents.md`](a2a-agents.md)) in `config/instance.toml`, add credentials to `.env`, then regenerate the egress allowlist and recreate affected services:

```bash
python3 -m dokimasia.service_env
docker compose up -d egress-proxy ops dokimasia
```

See [**Quiet Hours**](decision-quiet-hours.md) and [**Home Assistant Alerts**](home-assistant.md).

---

## Step 6: Safe Rollout (`dark` -> `card_only` -> `flag_only` -> `move`)

In `config/mailboxes/<label>.toml` under `[actions]`:

1. **`mode = "dark"`:** Logs verdicts in the portal without modifying IMAP flags or folders. Verify `SPF/DKIM/DMARC` and `authserv_id` in **Mail Stream**.
2. **`mode = "card_only"`:** Publishes portal cards and push alerts without automatic IMAP writes (also used when pausing writes in the portal).
3. **`mode = "flag_only"`:** Flags warnings in `INBOX` (`Dokimasia-*` keywords / Apple Mail colors / Gmail `Dokimasia/<State>` labels).
4. **`mode = "move"`:** Keeps `suspicious` mail flagged in `INBOX` and moves confirmed `phishing` (or independently supported Investigator phishing upgrades on unread mail) to `AI Quarantine`, preserving `\Seen` and human stars.

After changing mailbox TOML settings: `docker compose restart dokimasia`.

---

## Troubleshooting

- **`PermissionError` on `/config/instance.toml`:** Containers run as UID `10001`. Keep `./config` readable (`0755` dirs, `0644` TOML files), run `python3 -m dokimasia.service_env`, and run `docker compose up -d`.
- **Login rejected (`401`) with `basic_session`:** Generate a colon-delimited hash (`scrypt:16384:8:1:...`) via `python3 -m dokimasia.decision_access --hash-password`, store it in `DOKIMASIA_PORTAL_PW_ADMIN`, and recreate `portal`.
- **`SPF/DKIM/DMARC` shows `none/none/none`:** `[imap].authserv_id` does not match the exact host before `;` in your provider's topmost `Authentication-Results` header. See [**IMAP Provider Setup**](imap-providers.md).
- **Provider connection fails (`egress failure`):** Run `python3 -m dokimasia.service_env` and recreate `egress-proxy` alongside `dokimasia`/`ops`. Check `docker compose logs --since 30m egress-proxy`.
- **`attachment-extractor` unhealthy on Ubuntu 24.04+:** Apply `compose.attachments-apparmor.yaml` under Step 5.
- **LLM truncation (`max_tokens`) or HTTP `400` on `temperature`:** Set `max_tokens = 0` and `temperature = "omit"` in `[investigator_llm]`, and use a fast non-reasoning model in `[llm]`.
