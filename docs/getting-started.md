# Getting Started & Installation

This guide takes you from a fresh Linux/macOS host with Docker Compose to a working [Dokimasia](https://dokimasia.dev) instance protecting one or more IMAP mailboxes in about 5 minutes.

Dokimasia supports **PostgreSQL + pgvector** as its sole database backend (bundled automatically in [`compose.yaml`](../compose.yaml)), pulls prebuilt multi-arch (`linux/amd64` + `linux/arm64`) images from GHCR by default, runs automatic database bootstrap/migrations on startup, and runs out of the box in **English** (`en`), **Dutch** (`nl`), or **German** (`de`).

---

## Prerequisites

1. **Docker Engine + Docker Compose v2** (`docker compose version`).
2. **An IMAP mailbox** — works with standard IMAP servers (Mailcow/Dovecot, Fastmail, generic IMAP with an **IMAP-only app password**) and **Gmail / Google Workspace** (App Password). *(Not supported: **Outlook.com / Hotmail / Microsoft 365**, which require OAuth2.)* See [**IMAP Provider Setup**](imap-providers.md) for details, including the Gmail setup steps and App Password scope trade-offs.
3. **An OpenAI-compatible LLM API key** (e.g. Ollama Cloud, OpenAI, OpenRouter, DeepInfra, or a local Ollama/vLLM server). See [**LLM Models & Provider Guide**](llm-providers.md) for recommended `[llm]` / `[investigator_llm]` setups and cost tips.

---

## Step 1: Clone the Repository

```bash
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
```

> **Security rule:** Never commit `config/instance.toml`, `config/mailboxes/`, or `.env` to Git (all are ignored in `.gitignore`). Secrets live in `.env` (mode `600`); `instance.toml` only references environment variable names (`*_env`) or file paths (`*_file`) and rejects inline secrets fail-closed.

---

## Step 2: Generate Starter Config & `.env` (`dokimasia-init`)

### Option A — Automated Setup Helper (Recommended)

Run the built-in stdlib setup helper (requires Python 3.12+; also supports `--non-interactive` flags, or `dokimasia-init` if installed) to generate `.env` (`chmod 600` with strong random PostgreSQL passwords, portal HMAC signing key, and `scrypt` portal login hash), `config/instance.toml`, and `config/mailboxes/primary.toml` (`chmod 755` directories / `chmod 644` secret-free TOML files so the non-root UID `10001` containers can read `/config` regardless of your host UID):

```bash
# Generic / self-hosted IMAP:
python3 -m dokimasia.init_cli

# Or with the Gmail App Password preset (spam = "auto", idle_seconds = 1200, mx.google.com):
python3 -m dokimasia.init_cli --provider gmail
```

*(See [**Gmail / Google Workspace setup**](imap-providers.md#gmail--google-workspace-app-password) to create a Google App Password. No Python 3.12 on the host? Run it via the prebuilt container image:)*

```bash
docker run --rm -it --entrypoint python --user "$(id -u):$(id -g)" \
  -e PYTHONPATH=/app -v "$PWD:/work" -w /work \
  ghcr.io/rvleij/dokimasia:latest -m dokimasia.init_cli
```

Then edit `.env` to set your real `DOKIMASIA_IMAP_PW_PRIMARY` and `OPENAI_API_KEY`.

### Option B — Manual Setup from Example Templates

`config/` holds **no secrets** and is bind-mounted read-only into non-root UID `10001` containers, so its directories and TOML files must be world-readable (`0755` / `0644`) while `.env` stays owner-only (`0600`):

```bash
mkdir -p config/mailboxes && chmod 755 config config/mailboxes
cp .env.example .env && chmod 600 .env
cp config/instance.example.toml config/instance.toml && chmod 644 config/instance.toml
cp config/mailbox.example.toml config/mailboxes/primary.toml && chmod 644 config/mailboxes/primary.toml
```

Before starting Docker Compose, update all three files:

1. **`.env`**: replace **every** placeholder — `POSTGRES_PASSWORD` & `PGPASSWORD` (same `openssl rand -hex 24` value), `DOKIMASIA_CARDS_PGPASSWORD` (different `openssl rand -hex 24`), `DOKIMASIA_CARD_SECRET` (`openssl rand -hex 32`), `DOKIMASIA_IMAP_PW_PRIMARY`, `OPENAI_API_KEY`, and (for the default `basic_session` portal auth) a `scrypt` login hash in `DOKIMASIA_PORTAL_PW_ADMIN`:
   ```bash
   python3 -m dokimasia.decision_access --hash-password
   ```
   Paste the `scrypt:16384:8:1:...` output into `DOKIMASIA_PORTAL_PW_ADMIN` in `.env` (leaving the placeholder string will reject every portal login; legacy `scrypt$...` hashes remain accepted when read without Compose `$` interpolation).
2. **`config/instance.toml`**: set `[mailboxes.primary].address`, `[instance].timezone`, `[instance].language` (`en`, `nl`, or `de`), and `[portal].auth_mode`.
3. **`config/mailboxes/primary.toml`**: set `[imap].host`, `[imap].mailbox`, **`[imap].authserv_id`** (the exact hostname before `;` in your provider's topmost `Authentication-Results` header — otherwise SPF/DKIM/DMARC report `none/none/none`), `[folders].spam` (`"auto"` on Gmail/RFC 6154 servers, `"Spam"` on Fastmail, `"Junk"` on Mailcow; `sent` and `archive` auto-discover automatically unless overridden), and `[llm]` (`base_url`, `model`).

*(Optional hardening)* To keep the writer `PGPASSWORD` completely out of the `portal` container's environment, copy only `DOKIMASIA_CARDS_PGPASSWORD`, `DOKIMASIA_CARD_SECRET`, and `DOKIMASIA_PORTAL_PW_*` into `.env.portal` (`chmod 600`) and add `DOKIMASIA_PORTAL_ENV_FILE=.env.portal` to `.env`.

> **Prefer zero passwords and automatic HTTPS?** Use [**Tailscale Serve (`auth_mode = "tailscale"`)**](hosting-tailscale.md) instead.

### Choosing LLM Models & Providers (Quick Tips)

Dokimasia uses a **two-tier LLM pipeline** in `config/mailboxes/<label>.toml` so you don't pay reasoning-model prices or latency on routine mail:

| Setup | `[llm]` (Phase 1 — 100% of mail) | `[investigator_llm]` (Phase 2 — ~5–15% Doubt/Pivot slice) |
|---|---|---|
| **Best accuracy & cost (Recommended)** | Fast, cheap non-reasoning chat model (e.g. `deepseek-v4.1-flash`, `gpt-4o-mini`) | Frontier reasoning model (`max_tokens = 0`, `temperature = "omit"`, `reasoning_effort = "medium"` or `"high"`) |
| **Simplest start** | One reliable fast model (`gpt-4o-mini`, `deepseek-v4.1-flash`) | *(Omit `[investigator_llm]` — Phase 2 inherits `[llm]`)* |
| **100% local (zero egress)** | Local Ollama / vLLM 8B–14B instruct model (e.g. `qwen3:14b`) | Local 24B–32B+ model *(or omit to share `[llm]`)* |

Key rules of thumb before you start:
- **Keep `[llm]` fast and non-reasoning:** Heavy thinking models in Phase 1 burn 10–20× more output tokens and stall inbox triage (`10–30s`/mail instead of `< 2s`). Save reasoning models for `[investigator_llm]`.
- **Reasoning models need `max_tokens = 0` and `temperature = "omit"`:** Hidden thinking tokens count against `max_tokens`, so a fixed cap like `2000` can truncate JSON mid-output (`finish_reason = "length"`).
- **Prefer providers with prompt caching:** Phase 1 sends the exact same system prompt on every email, so prefix caching (OpenAI, OpenRouter sticky routes, local vLLM/SGLang) cuts input costs substantially.
- **Local Ollama requires a non-empty dummy key:** Set `OLLAMA_API_KEY=ollama` in `.env` so Dokimasia's fail-closed key loader passes even when your local server ignores authentication.

👉 For provider URLs, copy-paste TOML configs (Ollama Cloud, OpenAI, OpenRouter, DeepInfra, local Ollama/vLLM), embeddings, and monthly cost estimates, see [**LLM Models & Provider Guide (`docs/llm-providers.md`)**](llm-providers.md).

---

## Step 3: Start Dokimasia (Automatic DB Bootstrap & Migrations)

```bash
docker compose up -d
docker compose ps
```

On startup, Docker Compose automatically:
1. Starts `postgres` (`pgvector/pgvector:pg17`) and creates the `vector` extension and `dokimasia` schema.
2. Runs the one-shot `migrate` service (`python -m dokimasia.migrate`), which provisions/syncs the least-privilege `dokimasia_cards` and `dokimasia_research_ready` PostgreSQL roles and applies `deploy/sql/001-baseline.sql` (and any future `002+` migrations) idempotently.
3. Starts `dokimasia` (multi-mailbox supervisor + Async Investigator + Sent Watch), `ops` (scheduled jobs + automatic 180-day read-only conversation profile backfill), and `portal` (`http://127.0.0.1:8793/`).

*(Prefer to build images locally from source instead of pulling GHCR images? Run `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.)*

Verify health and logs:

```bash
docker compose logs -f dokimasia ops portal
curl -fsS http://127.0.0.1:8793/healthz
# Expected: ok
```

> **Note on credential-free / dummy-IMAP smoke tests:** If you start the stack with placeholder IMAP settings (such as `imap.example.com`) before configuring a real mailbox, `postgres`, `migrate`, `portal`, and `dokimasia` (which stays up fail-closed while logging IMAP connection errors) will run cleanly, while `ops` will intentionally report `unhealthy` until at least one mailbox is reachable for scheduled baseline/backfill jobs.

Open `http://127.0.0.1:8793/` in your browser (or via SSH port forward / Tailscale Serve) to inspect **Overview**, **Mail Stream**, **Investigated**, **Senders & Learning**, and **Statistics**:

<a href="images/portal-overview.png"><img src="images/portal-overview.png" width="480" alt="Dokimasia Portal Overview dashboard"></a>

### Which Container Image Should I Use? (`runtime` vs. `attested`)

GHCR publishes four multi-arch (`linux/amd64` + `linux/arm64`) images (all mirrored with identical tags and digests to Docker Hub under `docker.io/rvleij/*`) built on the same digest-pinned `python:3.14-slim-trixie` base (non-root `uid 10001`, no `pip`/`ensurepip`):

| Image (GHCR default) | Docker Hub mirror | Target | What's inside | When to use |
|---|---|---|---|---|
| `ghcr.io/rvleij/dokimasia` | `rvleij/dokimasia` | `runtime` | Lean core app (`dokimasia.runner` default entrypoint), **no Docker CLI**, zero Docker socket access | **Default for standard self-hosters** (`migrate`, `dokimasia`, `ops`, `portal` in `compose.yaml`) |
| `ghcr.io/rvleij/dokimasia-extractor` | `rvleij/dokimasia-extractor` | `runtime` | Offline `network_mode: none` + `bubblewrap` PDF/QR/URI/SVG/ICS/Office sandbox | **Default optional attachment sandbox** (`--profile attachments`) |
| `ghcr.io/rvleij/dokimasia-attested` | `rvleij/dokimasia-attested` | `attested` | Same runtime base + baked `docker`/`docker-compose` CLI, `deploy/` & `tests/`, `/app/build-manifest.json`, and 7 build-verified manifest labels (`org.dokimasia.build.manifest_sha` + 6 `org.dokimasia.manifest.*`; `dokimasia.main` default entrypoint) | **Operator / integrity deployments:** used automatically by `--profile operator` (`watchdog` + `status`, opt-in read-only Docker socket) or across all managed units in attested release-train fleets ([`docs/release-playbook.md`](release-playbook.md)) |
| `ghcr.io/rvleij/dokimasia-extractor-attested` | `rvleij/dokimasia-extractor-attested` | `attested` | Same offline extractor sandbox + build-verified `org.dokimasia.extractor.source_sha` label | **Attested operator fleets** enabling the attachment overlay via `scripts/dokimasia-release-train.py` |

> **Rule of thumb:** Stick with the default `runtime` images (`docker compose up -d` and optional `--profile attachments`) unless you explicitly opt into `--profile operator` or manage an attested release-train fleet with `dokimasia.integrity` and `dokimasia-deploy-watch.py`.
>
> **Prefer pulling from Docker Hub instead of GHCR?** `compose.yaml` defaults to GHCR, but you can switch to the Docker Hub mirror in `.env` without editing `compose.yaml`:
> ```env
> DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:latest
> DOKIMASIA_EXTRACTOR_IMAGE=docker.io/rvleij/dokimasia-extractor:latest
> DOKIMASIA_OPERATOR_IMAGE=docker.io/rvleij/dokimasia-attested:latest
> ```

---

## Step 4: Multi-Mailbox Setup (Family / Small Team)

Add additional `[mailboxes.<label>]` blocks in `config/instance.toml` and one corresponding TOML file under `config/mailboxes/`. `dokimasia.runner` supervises **one isolated subprocess per mailbox** automatically (preserving the 1-writer-per-mailbox safety invariant).

Each mailbox can define its own `alert_recipient`, portal principal scope, and optional `[mailboxes.<label>.a2a.<agent>]` bindings so private mailbox contents never cross between users.

---

## Step 5: Optional Profiles & Features

### Enable Hardened Deep Attachment Sandbox (PDF/QR/URI, SVG, ICS, Office XML)

To inspect PDF text, QR codes, PDF URI annotations, `.svg` scripts/links, `.ics` external links, and Office XML remote templates/hyperlinks inside an isolated `network_mode: none` + `bubblewrap` container:

```bash
# Set [features].attachment_extractor = true in config/instance.toml, then:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

> **Ubuntu 24.04+ hosts (`AppArmor` + unprivileged user namespaces):** Ubuntu 24.04 enables `kernel.apparmor_restrict_unprivileged_userns=1` by default. Under that kernel setting, Docker's `apparmor=docker-default` profile blocks `bubblewrap` (`bwrap --unshare-all`) from creating its inner unprivileged user/mount namespace, causing `attachment-extractor` healthchecks to fail or return `sandbox_failed` (Dokimasia fails closed and never falls back to in-process parsing).
>
> To verify whether your host hits this:
> ```bash
> sysctl kernel.apparmor_restrict_unprivileged_userns
> docker compose ps attachment-extractor
> ```
> If `attachment-extractor` reports `unhealthy` on Ubuntu 24.04+, create a small local override file (`compose.attachments-apparmor.yaml`) that relaxes **only** the outer AppArmor label on `attachment-extractor` while keeping `no-new-privileges:true`, the custom `seccomp=./deploy/seccomp-extractor.json` syscall filter, `cap_drop: [ALL]`, `read_only: true`, and `network_mode: none` strictly enforced:
> ```yaml
> services:
>   attachment-extractor:
>     security_opt: !override
>       - no-new-privileges:true
>       - apparmor=unconfined
>       - seccomp=./deploy/seccomp-extractor.json
> ```
> Then start with:
> ```bash
> DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose \
>   -f compose.yaml -f compose.attachments-apparmor.yaml \
>   --profile attachments up -d
> ```
> If `kernel.apparmor_restrict_unprivileged_userns` is `1` and `bwrap` still reports `sandbox_failed` under `apparmor=unconfined`, either install a dedicated host AppArmor profile granting `userns` to the extractor container (recommended) or relax the host sysctl (`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, persisted via `/etc/sysctl.d/`). *(If building locally from source, also include `-f compose.build.yaml` and `--build`.)*

### Seed Public Scam Playbooks (Optional — Requires Embedding API Key)

Once an embedding API key (`DOKIMASIA_RELATION_LIVE_KEY` or `DEEPINFRA_API_KEY`) is configured in `.env`, seed curated PII-free attack patterns into `public_tactic_memory`:

```bash
docker compose exec ops python scripts/seed_tactic_memory.py --packs global-en
# Or global English + Dutch regional packs:
docker compose exec ops python scripts/seed_tactic_memory.py --packs global-en,nl
```

### Enable Push Notifications

Edit `[notifications]` in `config/instance.toml` to enable `ntfy`, `webhook`, `telegram`, or `matrix` (with optional `[notifications.recipients.<label>]` per-recipient overrides), then restart `ops`:

```toml
[notifications]
backend = "ntfy"
push_min_severity = "suspicious"

[notifications.ntfy]
server = "https://ntfy.sh"
token_env = "DOKIMASIA_NTFY_TOKEN"

[notifications.ntfy.recipients.primary]
topic = "my-private-dokimasia-topic"   # or topic_env = "DOKIMASIA_NTFY_TOPIC_PRIMARY"
```

```bash
docker compose restart ops
```

To defer non-urgent overnight push notifications into a single morning summary while keeping urgent Class-1 alerts immediate, see [**Quiet Hours (`docs/decision-quiet-hours.md`)**](decision-quiet-hours.md). For native Android & iOS Companion App alerts with 1-tap decision links via Home Assistant (standalone or alongside Matrix/ntfy), see [**Home Assistant Alerts (`docs/home-assistant.md`)**](home-assistant.md).

### Connect a Personal Agent via A2A (Optional)

To let the async Investigator ask your own self-hosted **personal AI agent** (or a specialist agent) for real-world case context (for example, whether an unexpected invoice, shipment, or appointment matches your notes or calendar), enable `[features].a2a_agents` and attach an agent per mailbox in `config/instance.toml`:

```toml
[features]
a2a_agents = true

[mailboxes.primary.a2a.personal]
endpoint = "http://personal-agent.internal:8080/a2a"
token_env = "DOKIMASIA_A2A_PERSONAL_TOKEN"
privacy_tier = "trusted_local_excerpt"   # default: "entity_only" (zero PII)
timeout_s = 10.0
daily_budget = 20
```

Add `DOKIMASIA_A2A_PERSONAL_TOKEN` to `.env`, then restart `dokimasia` (`docker compose restart dokimasia`). A2A responses are strictly **advisory-only**, nonce-wrapped against prompt injection, and scoped to a single mailbox. See [**A2A Personal & Specialist Agents (`docs/a2a-agents.md`)**](a2a-agents.md) for the full JSON-RPC 2.0 `SendMessage` wire protocol and privacy-tier reference.

---

## Step 6: Safe Rollout Ramp (`dark` -> `flag_only` -> `move`)

Always roll out a new mailbox in three calm stages in `config/mailboxes/primary.toml`:

1. **`mode = "dark"` (Day 1–2):** Classifies every incoming email and records everything in the portal **without touching any IMAP flags or folders**. Verify authentication headers (`SPF/DKIM/DMARC`), false-positive rate, and `authserv_id` in **Mail Stream**.
2. **`mode = "flag_only"` (Day 3–5):** Suspicious messages receive a flag in your inbox (`$MailFlagBit*` color flag, optional Thunderbird tag, or standard `\Flagged`) and remain in `INBOX`.
3. **`mode = "move"` (Steady state):** Dokimasia flags suspicious messages, copies high-risk threats to `AI Quarantine` (or your configured `[folders].review` folder) with Message-ID verification, and removes the inbox copy using single-UID `UID EXPUNGE` (`UIDPLUS`, or guarded bare `EXPUNGE`). Your unread state (`\Seen`) is never modified.

After editing `config/mailboxes/primary.toml`, restart the daemon:

```bash
docker compose restart dokimasia
```

---

## Troubleshooting

- **`dokimasia`, `ops`, or `portal` crash-loops with `PermissionError: [Errno 13] Permission denied: '/config/instance.toml'`:**
  - *Cause:* The containers run as non-root UID `10001`, so bind-mounted `./config` directories (`0700`) or TOML files (`0600`) owned by another host UID cannot be read.
  - *Fix:* `config/` contains no secrets (all secrets stay in `.env` at mode `0600`). Make `config/` traversable and its TOML files world-readable (`chmod 755 config config/mailboxes && chmod 644 config/instance.toml config/mailboxes/*.toml`) or re-run `python3 -m dokimasia.init_cli --force`, then `docker compose restart dokimasia ops portal`.
- **`migrate` fails with `DOKIMASIA_CARDS_PGPASSWORD is required`:** Set `DOKIMASIA_CARDS_PGPASSWORD` in `.env` and re-run `docker compose up -d`.
- **Portal rejects your `basic_session` password with `401 Invalid credentials` (and `docker compose` warns `The "<hex>" variable is not set. Defaulting to a blank string.`):**
  - *Cause:* Docker Compose interpolates `$...` tokens inside `env_file` (`.env` / `.env.portal`). A legacy `scrypt$16384$8$1$<salt>$<dk>` hash has its salt or digest silently stripped whenever a hex segment starts with `a`–`f`.
  - *Fix:* Regenerate the hash with `python3 -m dokimasia.decision_access --hash-password` (which now emits Compose-safe `scrypt:16384:8:1:<salt>:<dk>` with no `$` characters), update `DOKIMASIA_PORTAL_PW_ADMIN` in `.env` (or `.env.portal`), and run `docker compose up -d portal`. (If you keep a legacy `scrypt$...` hash in a Compose `env_file`, either replace it with the colon-delimited form or escape every `$` as `$$`.)
- **`SPF/DKIM/DMARC` shows `none/none/none` on normal incoming mail:** Your `[imap].authserv_id` in `config/mailboxes/primary.toml` does not match the exact hostname stamped in your provider's topmost `Authentication-Results` header. Check [**IMAP Provider Setup**](imap-providers.md).
- **Flags appear as standard stars in Gmail:** Expected — Gmail IMAP does not support custom `$MailFlagBit*` keywords, so Dokimasia automatically detects `PERMANENTFLAGS` and applies standard `\Flagged` while verifying PostgreSQL ledger ownership before any automated unflagging so your own Gmail stars stay intact.
- **Container exits with `inline secret key ... is forbidden`:** Move the secret value into `.env` and reference its variable name via `*_env` in `instance.toml`.
- **`attachment-extractor` is `unhealthy` or logs `sandbox_failed` on Ubuntu 24.04+:** `kernel.apparmor_restrict_unprivileged_userns=1` blocks nested `bwrap` under `apparmor=docker-default`. Apply the `compose.attachments-apparmor.yaml` override documented under **Step 5 → Enable Hardened Deep Attachment Sandbox** above.
- **LLM calls fail with `output truncated at max_tokens=...` or HTTP `400` on `temperature`:** You are likely using a reasoning model with a fixed token cap or unsupported `temperature` parameter. Set `max_tokens = 0` and `temperature = "omit"` in `[investigator_llm]` (and keep a fast non-reasoning model in `[llm]`). See [**LLM Models & Provider Guide**](llm-providers.md#troubleshooting).
