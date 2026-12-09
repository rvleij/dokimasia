# Getting Started & Installation

This guide takes you from a fresh Linux/macOS host with Docker Compose to a working [Dokimasia](https://dokimasia.dev) instance protecting one or more IMAP mailboxes in about 5 minutes.

Dokimasia supports **PostgreSQL + pgvector** as its sole database backend (bundled automatically in [`compose.yaml`](../compose.yaml)), pulls prebuilt multi-arch (`linux/amd64` + `linux/arm64`) images from GHCR by default, runs automatic database bootstrap/migrations on startup, and runs out of the box in **English** (`en`), **Dutch** (`nl`), or **German** (`de`).

---

## Prerequisites

1. **Docker Engine + Docker Compose v2** (`docker compose version`).
2. **An IMAP mailbox** with an **IMAP-only app password** (never grant SMTP send access). See [**IMAP Provider Setup**](imap-providers.md) for Mailcow/Dovecot, Fastmail, Gmail, and generic IMAP.
3. **An OpenAI-compatible LLM API key** (e.g. Ollama Cloud, OpenAI, DeepInfra, OpenRouter, or a local Ollama server).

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

Run the built-in stdlib setup helper to generate `.env` (`chmod 600` with strong random PostgreSQL passwords, portal HMAC signing key, and `scrypt` portal login hash), `config/instance.toml`, and `config/mailboxes/primary.toml`:

```bash
python3 -m dokimasia.init_cli
```

*(No Python 3.12 on the host? Run it via the prebuilt container image: `docker run --rm -it -v "$PWD:/work" -w /work ghcr.io/rvleij/dokimasia:1 python -m dokimasia.init_cli`.)*

Then edit `.env` to set your real `DOKIMASIA_IMAP_PW_PRIMARY` and `OPENAI_API_KEY`.

### Option B — Manual Setup from Example Templates

```bash
mkdir -p config/mailboxes && chmod 700 config config/mailboxes
cp .env.example .env && chmod 600 .env
cp config/instance.example.toml config/instance.toml
cp config/mailbox.example.toml config/mailboxes/primary.toml
```

Generate random values for `POSTGRES_PASSWORD`/`PGPASSWORD`, `DOKIMASIA_CARDS_PGPASSWORD`, and `DOKIMASIA_CARD_SECRET` (`openssl rand -hex 24` / `32`), plus a `scrypt` portal login hash if using `auth_mode = "basic_session"`:

```bash
python3 -m dokimasia.decision_access --hash-password
```

Paste the `scrypt$16384$8$1$...` output into `DOKIMASIA_PORTAL_PW_ADMIN` in `.env`.

*(Optional hardening)* To keep the writer `PGPASSWORD` completely out of the `portal` container's environment, copy only `DOKIMASIA_CARDS_PGPASSWORD`, `DOKIMASIA_CARD_SECRET`, and `DOKIMASIA_PORTAL_PW_*` into `.env.portal` (`chmod 600`) and add `DOKIMASIA_PORTAL_ENV_FILE=.env.portal` to `.env`.

> **Prefer zero passwords and automatic HTTPS?** Use [**Tailscale Serve (`auth_mode = "tailscale"`)**](hosting-tailscale.md) instead.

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

Open `http://127.0.0.1:8793/` in your browser (or via SSH port forward / Tailscale Serve) to inspect **Overview**, **Mail Stream**, **Investigated**, **Senders & Learning**, and **Statistics**.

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

To defer non-urgent overnight push notifications into a single morning summary while keeping urgent Class-1 alerts immediate, see [**Quiet Hours (`docs/decision-quiet-hours.md`)**](decision-quiet-hours.md).

---

## Step 6: Safe Rollout Ramp (`dark` -> `flag_only` -> `move`)

Always roll out a new mailbox in three calm stages in `config/mailboxes/primary.toml`:

1. **`mode = "dark"` (Day 1–2):** Classifies every incoming email and records everything in the portal **without touching any IMAP flags or folders**. Verify authentication headers (`SPF/DKIM/DMARC`), false-positive rate, and `authserv_id` in **Mail Stream**.
2. **`mode = "flag_only"` (Day 3–5):** Suspicious messages receive a flag in your inbox (`$MailFlagBit*` color flag, optional Thunderbird tag, or standard `\Flagged`) and remain in `INBOX`.
3. **`mode = "move"` (Steady state):** Dokimasia flags suspicious messages, copies high-risk threats to `AI Quarantine` (or your configured `[folders].review` folder) with Message-ID verification, and removes the inbox copy using guarded `EXPUNGE`. Your unread state (`\Seen`) is never modified.

After editing `config/mailboxes/primary.toml`, restart the daemon:

```bash
docker compose restart dokimasia
```

---

## Troubleshooting

- **`migrate` fails with `DOKIMASIA_CARDS_PGPASSWORD is required`:** Set `DOKIMASIA_CARDS_PGPASSWORD` in `.env` and re-run `docker compose up -d`.
- **Portal rejects your `basic_session` password:** Verify `DOKIMASIA_PORTAL_PW_ADMIN` in `.env` uses the `scrypt$16384$8$1$...` format produced by `python3 -m dokimasia.decision_access --hash-password`.
- **`SPF/DKIM/DMARC` shows `none/none/none` on normal incoming mail:** Your `[imap].authserv_id` in `config/mailboxes/primary.toml` does not match the exact hostname stamped in your provider's topmost `Authentication-Results` header. Check [**IMAP Provider Setup**](imap-providers.md).
- **Flags appear as standard stars in Gmail:** Expected — Gmail IMAP does not support custom `$MailFlagBit*` keywords, so Dokimasia automatically detects `PERMANENTFLAGS` and applies standard `\Flagged`.
- **Container exits with `inline secret key ... is forbidden`:** Move the secret value into `.env` and reference its variable name via `*_env` in `instance.toml`.
- **`attachment-extractor` is `unhealthy` or logs `sandbox_failed` on Ubuntu 24.04+:** `kernel.apparmor_restrict_unprivileged_userns=1` blocks nested `bwrap` under `apparmor=docker-default`. Apply the `compose.attachments-apparmor.yaml` override documented under **Step 5 → Enable Hardened Deep Attachment Sandbox** above.
