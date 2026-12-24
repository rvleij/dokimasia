# Getting Started & Installation

This guide walks you from a fresh Linux or macOS host running Docker Compose to a working [Dokimasia](https://dokimasia.dev) instance protecting one or more IMAP mailboxes in about 5 minutes.

Dokimasia uses **PostgreSQL + pgvector** (bundled cleanly in [`compose.yaml`](../compose.yaml)), pulls prebuilt multi-arch (`linux/amd64` + `linux/arm64`) images from GHCR by default, runs automatic database bootstrap and migrations on startup, and works out of the box in **English** (`en`), **Dutch** (`nl`), or **German** (`de`).

---

## Prerequisites

1. **Docker Engine + Docker Compose >= 2.24.0** (`docker compose version`).
2. **An IMAP mailbox** — works with standard IMAP servers (Mailcow/Dovecot, Fastmail, generic IMAP with an **IMAP-only app password**) and **Gmail / Google Workspace** (App Password). *(Not supported: **Outlook.com / Hotmail / Microsoft 365**, which require OAuth2.)* See [**IMAP Provider Setup**](imap-providers.md) for setup details and App Password notes.
3. **An OpenAI-compatible LLM API key** (e.g. Ollama Cloud, OpenAI, OpenRouter, DeepInfra, or a local Ollama/vLLM server). See [**LLM Models & Provider Guide**](llm-providers.md) for recommended `[llm]` / `[investigator_llm]` setups and monthly cost estimates.

---

## Step 1: Clone the Repository

```bash
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
```

> **Security rule:** Never commit `config/instance.toml`, `config/mailboxes/`, or `.env` to Git (all are listed in `.gitignore`). Keep secrets in `.env` (mode `600`); `instance.toml` only references environment variable names (`*_env`) or file paths (`*_file`) and refuses inline secrets.

---

## Step 2: Generate Starter Configuration & `.env`

### Guided Setup Wizard (Recommended)

Run the built-in setup assistant (requires Python 3.12+; supports `--non-interactive` flags as well as the installed `dokimasia-init` alias) to generate `.env` (`chmod 600` with random PostgreSQL passwords, portal signing key, and `scrypt` portal login hash), `config/instance.toml`, and `config/mailboxes/primary.toml` (`chmod 755` folders / `chmod 644` secret-free TOML files so non-root UID `10001` containers can read `/config`):

```bash
# Generic / self-hosted IMAP:
python3 -m dokimasia.init_cli

# Or with the Gmail App Password preset (spam = "auto", idle_seconds = 1200, mx.google.com):
python3 -m dokimasia.init_cli --provider gmail
```

*(See [**Gmail / Google Workspace setup**](imap-providers.md#gmail--google-workspace-app-password) to create a Google App Password. No Python 3.12 on your host? Run the wizard inside the container image:)*

```bash
docker run --rm -it --entrypoint python --user "$(id -u):$(id -g)" \
  -e PYTHONPATH=/app -v "$PWD:/work" -w /work \
  ghcr.io/rvleij/dokimasia:latest -m dokimasia.init_cli
```

Then edit `.env` to fill in your real `DOKIMASIA_IMAP_PW_PRIMARY` and `OPENAI_API_KEY`.

### Manual Setup from Example Templates

`config/` holds **no secrets** and mounts read-only into non-root UID `10001` containers, so its folders and files stay readable (`0755` / `0644`) while `.env` stays owner-only (`0600`):

```bash
mkdir -p config/mailboxes && chmod 755 config config/mailboxes
cp .env.example .env && chmod 600 .env
cp config/instance.example.toml config/instance.toml && chmod 644 config/instance.toml
cp config/mailbox.example.toml config/mailboxes/primary.toml && chmod 644 config/mailboxes/primary.toml
```

Before starting Docker Compose, update all three files:

1. **`.env`**: replace **every** placeholder — `POSTGRES_PASSWORD` & `PGPASSWORD` (same `openssl rand -hex 24` value), `DOKIMASIA_CARDS_PGPASSWORD` (different `openssl rand -hex 24`), `DOKIMASIA_CARD_SECRET` (`openssl rand -hex 32`), `DOKIMASIA_IMAP_PW_PRIMARY`, `OPENAI_API_KEY`, and (for default `basic_session` portal login) a `scrypt` password hash in `DOKIMASIA_PORTAL_PW_ADMIN`:
   ```bash
   python3 -m dokimasia.decision_access --hash-password
   ```
   Paste the `scrypt:16384:8:1:...` output into `DOKIMASIA_PORTAL_PW_ADMIN` in `.env` (leaving the placeholder rejects all logins; legacy `scrypt$...` hashes still work when read without Compose `$` interpolation).
2. **`config/instance.toml`**: set `[mailboxes.primary].address`, `[instance].timezone`, `[instance].language` (`en`, `nl`, or `de`), and `[portal].auth_mode`.
3. **`config/mailboxes/primary.toml`**: set `[imap].host`, `[imap].mailbox`, **`[imap].authserv_id`** (the exact hostname before `;` in your provider's topmost `Authentication-Results` header — otherwise SPF/DKIM/DMARC report `none/none/none`), `[folders].spam` (`"auto"` on Gmail/RFC 6154 servers, `"Spam"` on Fastmail, `"Junk"` on Mailcow; `sent` and `archive` auto-discover unless overridden), and `[llm]` (`base_url`, `model`).

The standard portal receives cards credentials and login settings. A dedicated `.env.portal` remains supported. Follow the [upgrade and configuration check](updating.md#service-environment-migration) for custom names or file locations.

The wizard prepares the service variable lists. After manual setup or changes to TOML variable references, run the following from the project root before starting the stack. Supply your usual profiles, overrides and environment file to Compose.

```bash
python3 -m dokimasia.service_env
docker compose config --format json | python3 -m dokimasia.service_env --check
```

For direct headless access choose the [LAN or VPN address](hosting-lan-session.md) in the wizard and enter the URL that clients use. Use that address in the health and login checks below.

> **Prefer zero passwords and automatic HTTPS?** Use [**Tailscale Serve (`auth_mode = "tailscale"`)**](hosting-tailscale.md) instead.

### Choosing LLM Models & Providers (Quick Tips)

Dokimasia uses a **two-tier AI pipeline** in `config/mailboxes/<label>.toml` so you do not pay reasoning-model prices or latency on routine mail:

| Setup | `[llm]` (Fast intake — 100% of mail) | `[investigator_llm]` (Deep investigation — ~5–15% uncertain slice) |
|---|---|---|
| **Best accuracy & cost (Recommended)** | Fast, cheap non-reasoning chat model (e.g. `deepseek-v4.1-flash`, `gpt-4o-mini`) | Frontier reasoning model (`max_tokens = 0`, `temperature = "omit"`, `reasoning_effort = "medium"` or `"high"`) |
| **Simplest start** | One reliable fast model (`gpt-4o-mini`, `deepseek-v4.1-flash`) | *(Omit `[investigator_llm]` — investigation inherits `[llm]`)* |
| **100% local (zero egress)** | Local Ollama / vLLM 8B–14B instruct model (e.g. `qwen3:14b`) | Local 24B–32B+ model *(or omit to share `[llm]`)* |

Rules of thumb before you start:
- **Keep `[llm]` fast and non-reasoning (and set `reasoning_effort` explicitly on hybrid models):** Slow thinking models in fast intake burn 10–20× more output tokens and stall inbox triage (`10–30s`/mail instead of `< 2s`). Hybrid models such as `deepseek-v4.1-flash-1214` default to `high` thinking if `reasoning_effort` is omitted, so set `reasoning_effort = "none"` or `"low"` explicitly in `[llm]` and reserve deep thinking for `[investigator_llm]`.
- **Use a distinct, low-hallucination model family for `[investigator_llm]`:** Pairing a fast model in `[llm]` with a cautious, low-hallucination reasoning model from a **different** family in `[investigator_llm]` avoids correlated blind spots on deep investigations and soft-floor clearances.
- **Reasoning models need `max_tokens = 0` and `temperature = "omit"`:** Hidden thinking tokens count toward `max_tokens`, so a fixed cap like `2000` can truncate JSON (`finish_reason = "length"`).
- **Prefer providers with prompt caching:** Fast intake sends the same system prompt on every email, so prefix caching (OpenAI, OpenRouter sticky routes, local vLLM/SGLang) lowers input cost substantially.
- **Local Ollama needs a non-empty dummy key:** Set `OLLAMA_API_KEY=ollama` in `.env` so Dokimasia's credential check succeeds even if your local server accepts unauthenticated requests.

👉 For provider URLs, copy-paste TOML configs (Ollama Cloud, OpenAI, OpenRouter, DeepInfra, local Ollama/vLLM), embeddings, and monthly cost estimates, see [**LLM Models & Provider Guide (`docs/llm-providers.md`)**](llm-providers.md).

---

## Step 3: Start Dokimasia (Automatic Database Setup)

```bash
docker compose up -d
docker compose ps -a
```

On startup, Docker Compose automatically:
1. Starts `postgres` (`pgvector/pgvector:0.8.7-pg17-trixie`) and enables `vector` support.
2. Runs the one-shot `migrate` container (`python -m dokimasia.migrate`), creating restricted portal database roles and applying ordered SQL migrations idempotently.
3. Starts `dokimasia` (live-first mailbox worker that immediately protects newly arriving mail, automatically runs silent background AI catch-up over the newest 30 days of `INBOX` mail while older mail awaits operator confirmation in the portal, plus Investigator and 7-day `Sent` Watch), `ops` (scheduled jobs + zero-LLM 180-day read-only conversation backfill across `INBOX`, `Archive`, and `Sent`), and `portal` (`http://127.0.0.1:8793/`).

*(Prefer to build images locally from source instead of pulling GHCR images? Run `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.)*

Verify health and logs:

```bash
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
# Expected: ok
```

### Verify scheduled work

A response of `ok` confirms portal readiness. Allow the worker to connect and the
first scheduled jobs to finish. Check that `migrate` exited with code 0, PostgreSQL
did not restart, and the worker, portal and Ops stay healthy. The following
command prints only job names, return codes and completion timestamps.

```bash
docker compose exec -T ops python - <<'PY'
import json
from pathlib import Path
jobs = json.loads(Path("/state-ops/scheduler.json").read_text())["jobs"]
for name in ("baseline", "profile-backfill", "digest"):
    job = jobs.get(name, {})
    print(name, job.get("returncode"), job.get("finished_at"), job.get("success_at"))
PY
```

Look for code 0 and matching completion and success timestamps. Missing values
mean the first run has not completed. Digest first runs at or after 08:00 in the
configured time zone. Empty folders are valid and need no manual harvest.
For failures, inspect `docker compose logs --tail=80 ops dokimasia` locally.
Keep logs and rendered configuration private.

Placeholder credentials can leave the portal working while scheduled jobs fail.
Verify the IMAP endpoint, app password and provider settings in the wizard files.
After correcting credentials run `python3 -m dokimasia.service_env` and
`docker compose up -d`, then confirm the next successful job. For a PostgreSQL
restart during initialization see [bootstrap recovery](updating.md#interrupted-postgresql-bootstrap).

Open `http://127.0.0.1:8793/` in your browser (or over SSH port forward / Tailscale Serve) to inspect **Overview**, **Mail Stream**, **Investigations**, **Senders & Learning**, and **Statistics**:

<a href="images/portal-overview.png"><img src="images/portal-overview.png" width="480" alt="Dokimasia Portal Overview dashboard"></a>

### Initial Inbox Catch-Up & Portal Controls (`[limits]`)

When connecting an existing mailbox with years of email for the first time, Dokimasia prioritizes live protection and bounded AI spend:

- **Live-first anchoring:** Startup anchors immediately at the current tip of `INBOX` so every newly arriving message is screened in `< 2 s` ahead of historical backlog slices.
- **Automatic 30-day silent catch-up:** Controlled in `config/mailboxes/<label>.toml` under `[limits]` (`initial_triage_days = 30`, `initial_triage_max_mails = 500`, `max_mails_per_cycle = 25`, `catchup_batch_size = 25`), Dokimasia quietly triages up to the newest 30 days of `INBOX` newest-first with push notifications suppressed, while populating Decision Cards in the portal. Set `initial_triage_days = 0` to watch only new arrivals from the current inbox tip.
- **Operator controls for older mail:** If older unprocessed `INBOX` mail remains, operators see a non-intrusive card in **Overview** (and full controls under **Senders & Learning**) with token estimates, scope choices (`Next 500`, `90 days`, `1 year`, or `Entire remaining inbox`), batch size (`10 / 25 / 50 / 100`), observe-only default toggle (leaving IMAP flags/folders untouched unless enabled), and `Pause / Resume / Cancel / Dismiss / Probe`.

### Standard (`runtime`) vs. Attested (`attested`) Images

GHCR publishes four multi-arch (`linux/amd64` + `linux/arm64`) images (mirrored identically to Docker Hub under `docker.io/rvleij/*`) on the same digest-pinned `python:3.14-slim-trixie` base (non-root `uid 10001`, no `pip`/`ensurepip`):

| Image (GHCR default) | Docker Hub mirror | Target | What's inside | When to use |
|---|---|---|---|---|
| `ghcr.io/rvleij/dokimasia` | `rvleij/dokimasia` | `runtime` | Lean core app, **no Docker CLI**, zero Docker socket access | **Default for standard self-hosters** (`migrate`, `dokimasia`, `ops`, `portal` in `compose.yaml`) |
| `ghcr.io/rvleij/dokimasia-extractor` | `rvleij/dokimasia-extractor` | `runtime` | Offline `network_mode: none` + `bubblewrap` PDF/QR/URI/OCR/SVG/ICS/Office sandbox | **Default optional attachment sandbox** (`--profile attachments`) |
| `ghcr.io/rvleij/dokimasia-attested` | `rvleij/dokimasia-attested` | `attested` | Same base + baked `docker`/`docker-compose` CLI, build manifest, and integrity labels | **Operator / integrity setups:** `--profile operator` (`watchdog` + `status`) or attested fleets ([`docs/release-playbook.md`](release-playbook.md)) |
| `ghcr.io/rvleij/dokimasia-extractor-attested` | `rvleij/dokimasia-extractor-attested` | `attested` | Same offline sandbox + OCR + source-verified integrity label | **Attested operator fleets** enabling the attachment overlay via `scripts/dokimasia-release-train.py` |

> **Rule of thumb:** Use the standard `runtime` images (`docker compose up -d` and optional `--profile attachments`) unless you explicitly run `--profile operator` or an attested operator fleet.
>
> **Prefer Docker Hub over GHCR?** Switch in `.env` without changing `compose.yaml`:
> ```env
> DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:latest
> DOKIMASIA_EXTRACTOR_IMAGE=docker.io/rvleij/dokimasia-extractor:latest
> DOKIMASIA_OPERATOR_IMAGE=docker.io/rvleij/dokimasia-attested:latest
> ```

---

## Step 4: Multi-Mailbox Setup & Mailbox Role Profiles (Family / Small Team)

Add additional `[mailboxes.<label>]` sections in `config/instance.toml` with one matching TOML file under `config/mailboxes/`. Dokimasia automatically runs **one isolated worker per mailbox** (keeping single-writer isolation intact).

Each mailbox can set its own `alert_recipient`, portal user scope, optional `[mailboxes.<label>.a2a.<agent>]` bindings, and an optional `[mailbox_profile]` section in its mailbox TOML so private mail and notifications never cross between family or team members and every inbox matches its real-world role:

```toml
[mailbox_profile]
policy_preset = "balanced" # "strict_personal" | "balanced" | "business_ap" | "inbound_support"
role_description = "Personal household inbox; routine utility bills, school, and club mail are normal."
```

- **`balanced` (default):** Works well for most personal and mixed inboxes.
- **`strict_personal`:** Tighter personal inbox that requires genuine prior outbound correspondence (not merely inbound history over time) or explicit confirmation before automatically observing a first-time business bank account number.
- **`business_ap`:** Billing or accounts-payable mailbox that routinely receives authenticated first-time supplier invoices.
- **`inbound_support`:** Support or helpdesk mailbox that routinely receives cold customer inquiries and referrals (suppressing referral-only noise on clean, high-confidence safe mail while keeping all credential, payment, personal-data, and hard security checks fully active).

---

## Step 5: Optional Profiles & Features

### Enable Hardened Offline Attachment Sandbox (PDF/QR/OCR, SVG, ICS, Office XML)

To inspect PDF active content, text, QR codes, URI annotations, offline Tesseract OCR on images/scanned PDFs, `.svg` scripts/links, `.ics` external links, and Office XML remote templates/hyperlinks inside an isolated offline container:

```bash
# Set [features].attachment_extractor = true in config/instance.toml, then:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

> **Ubuntu 24.04+ hosts (`AppArmor` + unprivileged user namespaces):** Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1` by default. Under that setting, Docker's default AppArmor profile blocks `bubblewrap` (`bwrap --unshare-all`) from creating its inner sandbox namespace, causing `attachment-extractor` to become unhealthy or report sandbox errors (Dokimasia never falls back to unsafe in-process parsing).
>
> To verify whether your host triggers this:
> ```bash
> sysctl kernel.apparmor_restrict_unprivileged_userns
> docker compose ps attachment-extractor
> ```
> If `attachment-extractor` reports `unhealthy` on Ubuntu 24.04+, create a small local `compose.attachments-apparmor.yaml` override relaxing **only** the outer AppArmor label while keeping `no-new-privileges:true`, custom seccomp (`./deploy/seccomp-extractor.json`), `cap_drop: [ALL]`, `read_only: true`, and `network_mode: none` active:
> ```yaml
> services:
>   attachment-extractor:
>     security_opt: !override
>       - no-new-privileges:true
>       - apparmor=unconfined
>       - seccomp=./deploy/seccomp-extractor.json
> ```
> Then launch with:
> ```bash
> DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose \
>   -f compose.yaml -f compose.attachments-apparmor.yaml \
>   --profile attachments up -d
> ```
> If `kernel.apparmor_restrict_unprivileged_userns` is `1` and `bwrap` still fails under `apparmor=unconfined`, either install a dedicated AppArmor profile granting `userns` to the extractor container (recommended) or relax the host sysctl (`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` in `/etc/sysctl.d/`). For attested deployments (`--profile operator`), also set `[features].extractor_apparmor = "unconfined"` (or your custom profile name) in `config/instance.toml` (or `DOKIMASIA_EXTRACTOR_APPARMOR` when omitted). *(When building locally, add `-f compose.build.yaml` and `--build`.)*

### Context-Aware IBAN Checks & Optional Web Search (Recommended)

Dokimasia handles bank account numbers (IBANs) according to context rather than flagging every account number in sight, while keeping automatically observed accounts clearly separated from verified ones:

- **Passive footer and newsletter IBANs are ignored:** Bank details printed in legal signatures, newsletters, promotions, or automatic-debit confirmations without a payment request do not interrupt you.
- **Logical first-time invoices are checked automatically:** When a genuine first-time invoice arrives after a real conversation (for example, a contractor following up on work you discussed) or from an authenticated, established business domain, the background Investigator checks the conversation and domain history. If everything is clean and authenticated, Dokimasia clears the message quietly and records that account number in an **observed** state (clearly distinct from independently verified accounts, with one-click *Verify* and *Revoke* controls in the portal). Repeat invoices with that same observed account continue clearing quietly without self-promoting to verified. Under `strict_personal`, cold or inbound-only business domains wait for genuine prior outbound correspondence or website confirmation.
- **With web search enabled (recommended):** Dokimasia can also confirm whether a first-time IBAN is published on the sender's own official website — even when payment details sit under customer service or terms and conditions — and check unfamiliar companies automatically.
- **What always stops and warns you:** Cold or out-of-context payment demands, unauthenticated invoices, incomplete body or attachment inspections, newly registered domains, revoked accounts, and **any changed IBAN** from a sender whose account number was already observed or verified always stop for your review — even if a different account number appears on a website.

**Privacy guarantees:** Search queries strip out your email address, personal details, phone numbers, URLs, and the IBAN itself before leaving your server. Website checks only ever connect over HTTPS to the authenticated sender's own domain — never to links placed inside an email.

Configure `[features].web_verification = true` and `[web_search]` in `config/instance.toml` using one of three supported providers:

**Option 1 — Brave Search (recommended cloud option, free tier available):**

```toml
[features]
web_verification = true

[web_search]
provider = "brave"
api_key_env = "BRAVE_SEARCH_API_KEY"
allow_canonical_domain_fetch = true
daily_budget_per_mailbox = 25
```

Add `BRAVE_SEARCH_API_KEY=...` to `.env`.

**Option 2 — Self-hosted SearXNG (no third-party search provider):**

```toml
[features]
web_verification = true

[web_search]
provider = "searxng"
base_url = "http://searxng:8080"
allow_canonical_domain_fetch = true
daily_budget_per_mailbox = 25
```

**Option 3 — Tavily:**

```toml
[features]
web_verification = true

[web_search]
provider = "tavily"
api_key_env = "TAVILY_API_KEY"
allow_canonical_domain_fetch = true
daily_budget_per_mailbox = 25
```

Add `TAVILY_API_KEY=...` to `.env`.

After saving your configuration and `.env` changes, regenerate the scoped service environment list and recreate `dokimasia` so the new environment variables take effect:

```bash
python3 -m dokimasia.service_env
docker compose up -d dokimasia
```

### Seed Public Scam Playbooks (Optional — Requires Embedding API Key)

Once an embedding API key (`DOKIMASIA_RELATION_LIVE_KEY` or `DEEPINFRA_API_KEY`) is set in `.env`, load curated PII-free scam patterns into semantic memory:

```bash
docker compose exec ops python scripts/seed_tactic_memory.py --packs global-en
# Or global English + Dutch regional packs:
docker compose exec ops python scripts/seed_tactic_memory.py --packs global-en,nl
```

### Enable Push Notifications

Configure `[notifications]` in `config/instance.toml` to enable `ntfy`, `webhook`, `telegram`, or `matrix` (with optional `[notifications.recipients.<label>]` per-recipient overrides), then restart `ops`:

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

To batch non-urgent overnight push notices into a morning summary while keeping urgent alerts immediate, see [**Quiet Hours (`docs/decision-quiet-hours.md`)**](decision-quiet-hours.md). For native Android & iOS Companion App alerts with 1-tap decision links via Home Assistant, see [**Home Assistant Alerts (`docs/home-assistant.md`)**](home-assistant.md).

### Connect a Personal Agent via A2A (Optional)

To let the background Investigator query your own self-hosted **personal AI assistant** (or specialist agent) for real-world context (such as whether a billed service or parcel matches your notes/calendar), enable `[features].a2a_agents` and attach an agent per mailbox in `config/instance.toml`:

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

Add `DOKIMASIA_A2A_PERSONAL_TOKEN` to `.env`, then run `python3 -m dokimasia.service_env && docker compose up -d dokimasia`. A2A answers stay strictly **advisory** and isolated per mailbox. See [**A2A Personal & Specialist Agents (`docs/a2a-agents.md`)**](a2a-agents.md).

---

## Step 6: Safe Rollout Ramp (`dark` → `card_only` → `flag_only` → `move`)

Roll out every new mailbox calmly in `config/mailboxes/primary.toml`:

1. **`mode = "dark"` (Day 1–2):** Evaluates incoming mail and logs verdicts in the portal **without changing IMAP flags or folders**. Verify `SPF/DKIM/DMARC` parsing, `authserv_id`, and noise levels under **Mail Stream**.
2. **`mode = "card_only"` (Optional):** Publishes Portal Decision Cards and alerts without writing automatic IMAP flags or moves. You can also pause any active mailbox into `card_only` temporarily from the Portal Overview (**Pause writes** / **Resume writes**).
3. **`mode = "flag_only"` (Day 3–5):** Suspicious mail gets flagged directly in `INBOX` via the unified durable action outbox (`$MailFlagBit*` color flag, `Dokimasia-*` keyword, optional Thunderbird tag, or Gmail `Dokimasia/<State>` label + `\Flagged`) and stays put.
4. **`mode = "move"` (Steady state):** Flags `suspicious` messages orange in `INBOX` (keeping Investigator-confirmed `suspicious` in `INBOX`), and moves clear `phishing` threats — as well as unread Dokimasia-flagged mail upgraded to `phishing` by the Investigator when independent evidence supports the move (safe/review → phishing upgrades without independent proof stay red-flagged in `INBOX`) — to `AI Quarantine` (or configured `[folders].review`) via the durable outbox with SHA-256/`Message-ID` verification and single-UID `UID EXPUNGE` (`UIDPLUS`, or guarded `safe_expunge`), while preserving human-set flags and unread state (`\Seen`).

In every non-dark mode, Dokimasia automatically enables Portal **"This is spam"** moves (to your resolved `[folders].spam` folder, with **Undo**) and background folder-move learning (`monitor_folder_moves = true`) so moving messages into `Junk`/`Spam` or `Archive` updates per-mailbox relation baselines and false-positive calibration. Either feature can be opted out per mailbox in `[actions]` (`allow_manual_spam_move = false`, `monitor_folder_moves = false`).

After changing `config/mailboxes/primary.toml`, restart the mail monitor:

```bash
docker compose restart dokimasia
```

---

## Troubleshooting

- **`dokimasia`, `ops`, or `portal` crash-loops with `PermissionError: [Errno 13] Permission denied: '/config/instance.toml'`:**
  - *Cause:* Containers run as non-root UID `10001`, so `./config` folders (`0700`) or TOML files (`0600`) owned by another host UID cannot be read.
  - *Fix:* Check the deployment account and read permissions on the generated TOML files. Run `python3 -m dokimasia.service_env` and `docker compose up -d`. Preserve existing credentials and keep secret files private.
- **`migrate` fails with `DOKIMASIA_CARDS_PGPASSWORD is required`:** Set `DOKIMASIA_CARDS_PGPASSWORD` in `.env` and re-run `docker compose up -d`.
- **Portal rejects your `basic_session` login with `401 Invalid credentials` (and Compose warns about unset variables):**
  - *Cause:* Docker Compose treats `$...` inside `.env` / `.env.portal` as variable interpolation, stripping segments of legacy `scrypt$...` hashes starting with `a`–`f`.
  - *Fix:* Generate a colon-delimited hash (`scrypt:16384:8:1:...`) via `python3 -m dokimasia.decision_access --hash-password`, save it in `.env` (`DOKIMASIA_PORTAL_PW_ADMIN`), and run `docker compose up -d portal` (or escape `$` as `$$` for legacy hashes).
- **`SPF/DKIM/DMARC` shows `none/none/none` on normal incoming mail:** `[imap].authserv_id` in `config/mailboxes/primary.toml` does not match the hostname stamped before `;` in your provider's topmost `Authentication-Results` header. See [**IMAP Provider Setup**](imap-providers.md).
- **Flags show as standard stars on Gmail:** Expected — Gmail does not support custom `$MailFlagBit*` keywords, so Dokimasia mirrors each state as a native `Dokimasia/<State>` Gmail label (`X-GM-EXT-1`, plus opt-in `Dokimasia/Checked`) alongside `\Flagged` (or labels-only with `gmail_star_warnings = false`). Dokimasia checks PostgreSQL ledger ownership before any automated unflagging or Investigator upgrade/quarantine move, leaving your manual stars untouched.
- **Container exits with `inline secret key ... is forbidden`:** Move secrets to `.env` and use `*_env` references in TOML config files.
- **`attachment-extractor` stays `unhealthy` on Ubuntu 24.04+:** `kernel.apparmor_restrict_unprivileged_userns=1` blocks nested `bwrap`. Apply the `compose.attachments-apparmor.yaml` override under **Step 5** above.
- **LLM calls fail with `output truncated at max_tokens=...` or HTTP `400` on `temperature`:** Set `max_tokens = 0` and `temperature = "omit"` in `[investigator_llm]`, and keep a fast non-reasoning model in `[llm]`. See [**LLM Models & Provider Guide**](llm-providers.md#troubleshooting).
