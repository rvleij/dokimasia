# Home Assistant Alerts (Android & iOS Companion App)

Dokimasia's `webhook` backend (`payload_format = "dokimasia"`) integrates directly with **Home Assistant (2024.10+)** using an official Automation Blueprint, giving you native **Android and iOS Companion App** push alerts across multiple devices with severity channels, retry deduplication, and 1-tap deep links directly to `/decisions/<id>`.

You do not need a separate mobile app, public ports on Home Assistant, or extra Dokimasia containers.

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

Home Assistant webhooks rely on the webhook ID as a bearer secret. Generate a high-entropy ID:

```bash
openssl rand -hex 24
```

Then create an automation from the **Dokimasia Email Security Alerts** blueprint:

1. Paste the generated hex secret into **Webhook ID**.
2. Keep **Restrict webhook to local network** enabled (`local_only: true`) unless Dokimasia reaches Home Assistant across a non-local proxy or tunnel.
3. Under **Companion App devices**, select one or more Android/iOS devices (phone, tablet) for this recipient.
   - Optional: if a device's `notify.mobile_app_*` action name was renamed after pairing, or you prefer an HA Notify Group, enter comma-separated `notify.*` names under **Extra notify actions or groups** (e.g. `notify.primary_devices`).
4. Leave **Minimum severity to notify** at `review` (or `suspicious`) if you want scheduled digests, weekly calibration reports, and operator watchdog silence notices (`info`) excluded from mobile push alerts. Note that Quiet Hours morning summaries arrive with `severity = "review"` — choose `review` to receive morning summaries on your phone, or `suspicious` to keep phones quiet for overnight summaries too.

> **Multi-household privacy requirement:** Dokimasia enforces unique destinations per recipient (`enforce_distinct_destinations`). Never share the same webhook URL across two Dokimasia recipients — create **one automation with its own unique `webhook_id`** per person, picking only their devices.

---

## 3. Configure Dokimasia (`.env` + `config/instance.toml`)

Keep the secret webhook URL inside `.env` (`chmod 600`), never inside `config/instance.toml`:

```dotenv
DOKIMASIA_HA_WEBHOOK_PRIMARY=http://192.168.1.50:8123/api/webhook/<your-48-hex-secret>
```

Choose either standalone Home Assistant delivery or side-by-side delivery alongside Matrix (`ntfy` / `telegram` work identically):

### Home Assistant Only (`backend = "webhook"`)

```toml
[notifications]
backend = "webhook"
push_min_severity = "suspicious"

[notifications.webhook]
payload_format = "dokimasia"

[notifications.webhook.recipients.primary]
url_env = "DOKIMASIA_HA_WEBHOOK_PRIMARY"
```

### Alongside Matrix (or `ntfy` / `telegram`)

Any recipient can fan out to multiple channels simultaneously using `backends = [...]` (note the plural key) while other household members stay on a single channel:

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

- **Keep digests in Matrix, live threats on phones:** Scheduled daily digests, weekly scorecards, and watchdog alerts omit `severity` in webhook payloads, which the blueprint maps to `info`. Leaving **Minimum severity to notify** at `review` (or `suspicious`) keeps routine digests in Matrix without buzzing phones. *(If you run `--profile operator` with `webhook` as the operator's only channel and want watchdog alerts in Home Assistant, either keep Matrix/ntfy alongside it or configure an operator automation with `min_severity: info`.)*
- **Retry & deduplication safety:** Each fan-out channel receives its own deduplication key, hashed into a deterministic `idempotency_key` (`mg-<32hex>`), and the blueprint sets `tag: "{{ trigger.json.idempotency_key }}"` on Companion App alerts so retries update in place instead of duplicating. Every channel listed for a recipient must succeed before a notification batch completes, so keep Home Assistant reliably reachable on the same host or LAN.

Regenerate the egress allowlist and recreate `egress-proxy` and `ops` so the new webhook URL and `.env` variable take effect:

```bash
python3 -m dokimasia.service_env
docker compose up -d egress-proxy ops
# Or, if you run the optional watchdog/status profile (`--profile operator`):
docker compose --profile operator up -d egress-proxy ops watchdog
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
2. Tapping the notification (or **Open in Dokimasia**) opens your Dokimasia portal decision directly.

---

## Security, Quiet Hours & Privacy Notes

- **Keep `local_only` enabled when possible:** Default `local_only: true` limits the webhook to local RFC1918/LAN requests so an internet-exposed Home Assistant instance cannot be triggered externally. If Dokimasia and HA connect across an encrypted tunnel or reverse proxy, use `https://` and a 48-hex (`192-bit`) `webhook_id`.
- **Works with Quiet Hours:** When using [`docs/decision-quiet-hours.md`](decision-quiet-hours.md), non-urgent mail batches into a morning summary (`severity = "review"` — delivered on phones when `min_severity` is `review`, hidden from phones when set to `suspicious`), while urgent detections (phishing, IBAN swaps, `Sent` Watch alerts) bypass quiet hours immediately with `severity = "urgent"` (`priority: high` / `ttl: 0` on Android, `time-sensitive` on iOS).
- **Persistent UI notifications stay off by default:** `enable_persistent_notification` shows sidebar notifications for `urgent` alerts only and defaults to `false`, since HA persistent notifications are visible to every user signed into the same Home Assistant instance.

---

## Troubleshooting

- **`NotifyRoutingError: decision recipients share a destination`:** Two recipients resolve to the same webhook URL. Create a separate HA automation and unique `webhook_id` per recipient.
- **Selected device receives no notification:** The blueprint derives `notify.mobile_app_<slug>` from the device's original integration name. If you renamed it later, check **Developer Tools → Actions** for the exact `notify.mobile_app_*` action name and enter it under **Extra notify actions or groups** (or target an HA Notify Group).
- **Docker container cannot resolve `homeassistant.local`:** mDNS (`.local`) is generally unavailable inside Docker bridge networks. Use Home Assistant's LAN IP (`http://192.168.1.50:8123/api/webhook/...`) or an internal DNS hostname.
- **Home Assistant returns `403` / drops the webhook:** `local_only: true` rejects requests routed through a reverse proxy or Tailscale IP (`100.64.0.0/10`). Route over direct LAN/Docker IP, or turn off **Restrict webhook to local network** only when protected by TLS and a strong `webhook_id`.
- **Tapping a notification shows a portal login prompt:** Normal when `basic_session` or `forward_auth` sessions expire — sign in once to open `/` and select the open decision, or tap the notification again to jump directly to `/decisions/<id>`. Under [`docs/hosting-tailscale.md`](hosting-tailscale.md) with Tailscale active on your phone, `/decisions/<id>` opens seamlessly.
