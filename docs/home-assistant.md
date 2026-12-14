# Home Assistant Alerts (Android & iOS Companion App)

Dokimasia's `webhook` backend (`payload_format = "dokimasia"`) integrates directly with **Home Assistant (2024.10+)** via an official Automation Blueprint so you get native **Android and iOS Companion App** push alerts—across multiple devices—with severity-based channels, retry deduplication, and 1-tap deep links straight into `/decisions/<id>`.

You do not need a separate mobile app, open public ports on Home Assistant, or any extra Dokimasia containers.

---

## 1. Import the Blueprint

Click the badge below to import [`dokimasia-alert-blueprint.yaml`](home-assistant/dokimasia-alert-blueprint.yaml) into Home Assistant:

[![Import Dokimasia Email Security Alerts Blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fraw.githubusercontent.com%2Frvleij%2Fdokimasia%2Fmain%2Fdocs%2Fhome-assistant%2Fdokimasia-alert-blueprint.yaml)

**Manual import (or air-gapped setup):**

1. In Home Assistant, go to **Settings → Automations & scenes → Blueprints → Import Blueprint** and paste:
   ```text
   https://raw.githubusercontent.com/rvleij/dokimasia/main/docs/home-assistant/dokimasia-alert-blueprint.yaml
   ```
   *(Or copy [`docs/home-assistant/dokimasia-alert-blueprint.yaml`](home-assistant/dokimasia-alert-blueprint.yaml) directly into `/config/blueprints/automation/dokimasia/dokimasia-alert-blueprint.yaml` and reload automations.)*

---

## 2. Generate a Unique Webhook ID (Per Recipient)

Home Assistant webhooks rely solely on the webhook ID as a bearer secret. Generate a high-entropy ID:

```bash
openssl rand -hex 24
```

Then create an automation from the **Dokimasia Email Security Alerts** blueprint:

1. Paste the generated hex secret into **Webhook ID**.
2. Keep **Restrict webhook to local network** enabled (`local_only: true`) unless Dokimasia reaches Home Assistant across a non-local proxy or tunnel.
3. Under **Companion App devices**, select one or more Android/iOS devices (phone, tablet) for this recipient.
   - Optional: if a device's `notify.mobile_app_*` action name was customized after pairing, or if you prefer an HA Notify Group, enter comma-separated `notify.*` names under **Extra notify actions or groups** (e.g. `notify.primary_devices`).
4. Leave **Minimum severity to notify** at `review` (or `suspicious`) if you want scheduled digests, weekly calibration reports, and operator watchdog silence alerts (`info`) excluded from phone alerts. Note that Quiet Hours overnight summaries arrive with `severity = "review"`—use `review` to receive morning summaries on your phones, or `suspicious` to suppress them on phones too.

> **Multi-household privacy requirement:** Dokimasia enforces `enforce_distinct_destinations` across all recipients. Never reuse the same webhook URL for two Dokimasia recipients—create **one automation with its own unique `webhook_id`** per household member, picking only that member's devices.

---

## 3. Configure Dokimasia (`.env` + `config/instance.toml`)

Keep the secret webhook URL inside `.env` (`chmod 600`), never hardcoded inside `config/instance.toml`:

```dotenv
DOKIMASIA_HA_WEBHOOK_PRIMARY=http://192.168.1.50:8123/api/webhook/<your-48-hex-secret>
```

Choose either standalone Home Assistant delivery or side-by-side delivery alongside Matrix (`ntfy` / `telegram` work identically):

### Option A — Home Assistant Only (`backend = "webhook"`)

```toml
[notifications]
backend = "webhook"
push_min_severity = "suspicious"

[notifications.webhook]
payload_format = "dokimasia"

[notifications.webhook.recipients.primary]
url_env = "DOKIMASIA_HA_WEBHOOK_PRIMARY"
```

### Option B — Alongside Matrix (or `ntfy` / `telegram`)

Dokimasia's `MultiNotifier` lets any recipient fan out to multiple backends simultaneously using `backends = [...]` (note the plural key) while leaving other household members on a single backend:

```toml
[notifications]
backend = "matrix"
push_min_severity = "suspicious"

# Fan out "primary" alerts to BOTH Matrix and Home Assistant;
# other recipients stay Matrix-only and do not need a webhook URL.
[notifications.recipients.primary]
backends = ["matrix", "webhook"]

[notifications.webhook]
payload_format = "dokimasia"

[notifications.webhook.recipients.primary]
url_env = "DOKIMASIA_HA_WEBHOOK_PRIMARY"
```

Notes when running Matrix + Home Assistant side-by-side:

- **Keep digests in Matrix, live threats on phones:** Scheduled daily digests, weekly calibration reports, and operator watchdog silence alerts omit `severity` in the webhook payload, which the blueprint maps to `info`. Leaving the blueprint's **Minimum severity to notify** at `review` (or `suspicious`) keeps digests in Matrix without buzzing phones. *(If you run `--profile operator` with `webhook` as the operator's only backend and want watchdog silence alerts in Home Assistant, either keep Matrix/ntfy alongside it or use an operator automation with `min_severity: info`.)*
- **Retry & deduplication safety:** `MultiNotifier` passes distinct per-backend transaction inputs (`<txn_key>:matrix`, `<txn_key>:webhook`), which `WebhookNotifier` hashes into a deterministic `idempotency_key` (`mg-<32hex>`), and the blueprint sets `tag: "{{ trigger.json.idempotency_key }}"` on Companion App notifications so retries update in place instead of duplicating. Because `MultiNotifier` requires every configured backend for a recipient to succeed before marking a batch sent, keep Home Assistant reliably reachable on the same LAN/host.

Recreate `ops` so it picks up the new `.env` variable and updated `config/instance.toml`:

```bash
docker compose up -d ops
# Or, if you run the optional watchdog/status profile (`--profile operator`):
docker compose --profile operator up -d ops watchdog
```

---

## 4. Smoke Test Safely

Send a synthetic `"dokimasia"` webhook payload from the host (or inside the `ops` network) before waiting for real mail:

```bash
curl -fsS -X POST \
  -H 'Content-Type: application/json' \
  -d '{
    "source": "dokimasia",
    "recipient": "primary",
    "severity": "urgent",
    "url": "https://dokimasia.your-tailnet.ts.net/decisions/1",
    "text": "Dokimasia test alert: verify Companion App channel and deep link.",
    "idempotency_key": "smoke-test-1",
    "timestamp": 1734200000
  }' \
  "http://192.168.1.50:8123/api/webhook/<your-48-hex-secret>"
```

Verify that:

1. All selected Android/iOS devices receive the alert in the **Dokimasia Urgent** channel (high priority on Android, time-sensitive interruption on iOS).
2. Tapping the notification (or the **Open in Dokimasia** action button) opens your Dokimasia portal URL directly.

---

## Security, Quiet Hours & Privacy Notes

- **Keep `local_only` enabled when possible:** Default `local_only: true` restricts the Home Assistant webhook endpoint to local RFC1918/LAN requests so an exposed HA instance cannot be triggered from the public internet. If Dokimasia and HA communicate over an encrypted tunnel or reverse proxy, use `https://` and a 48-hex (`192-bit`) `webhook_id`.
- **Works with Quiet Hours:** When using [`docs/decision-quiet-hours.md`](decision-quiet-hours.md), non-urgent mail batches into a morning summary (`severity = "review"`—received when `min_severity` is `review`, suppressed on phones when set to `suspicious`), while urgent Class-1 detections (phishing, IBAN swaps, Sent Watch alerts) bypass quiet hours immediately and arrive with `severity = "urgent"` (`priority: high` / `ttl: 0` on Android, `time-sensitive` on iOS).
- **Persistent UI notifications stay off by default:** `enable_persistent_notification` creates Home Assistant sidebar notifications for `urgent` alerts only, and defaults to `false` because Home Assistant persistent notifications are visible to every user logged into a shared HA instance.

---

## Troubleshooting

- **`NotifyRoutingError: decision recipients share a destination`:** Two configured recipients resolve to the same webhook URL. Give each recipient its own Home Assistant automation and unique `webhook_id`.
- **Selected device does not receive notifications:** The blueprint derives `notify.mobile_app_<slug>` from the device's original integration `name`. If you renamed the notify service inside the Companion App or HA, check **Developer Tools → Actions** for the exact `notify.mobile_app_*` action name and enter it in **Extra notify actions or groups** (or target an HA Notify Group).
- **Docker container cannot resolve `homeassistant.local`:** mDNS (`.local`) is normally unavailable inside Docker bridge networks. Use Home Assistant's LAN IP (`http://192.168.1.50:8123/api/webhook/...`) or an internal DNS hostname instead.
- **Home Assistant returns `403` / ignores the webhook:** Check if `local_only: true` is rejecting requests arriving via a reverse proxy or Tailscale IP (`100.64.0.0/10`). Route over the direct LAN/Docker IP, or disable **Restrict webhook to local network** only if HA is behind TLS and your `webhook_id` is randomly generated.
- **Tapping the notification opens a portal login screen:** Expected when using `basic_session` or `forward_auth` after a session expires—sign in once to restore your session (under `basic_session`, login lands on `/` where the open decision is listed, or tap the notification once more to jump straight to `/decisions/<id>`). With [`docs/hosting-tailscale.md`](hosting-tailscale.md) and the Tailscale mobile app active, opening `/decisions/<id>` is seamless.
