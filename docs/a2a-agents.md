# A2A Personal & Specialist Agents

When Dokimasia's background **Investigator** reviews an ambiguous email (the ~5–15% slice triggering deeper review), it can query an opt-in **A2A (Agent-to-Agent) JSON-RPC 2.0** endpoint to ask **your own personal AI assistant** — or a trusted specialist agent — for real-world context about the case.

For example, when an unfamiliar sender emails about an invoice, a parcel, a contractor quote, or a calendar update, your mailbox's personal agent can help answer questions like:

- *"Did the user recently place an order, request a quote, or schedule an appointment with this organization?"*
- *"Is this vendor or contact known in the user's personal notes, tasks, or calendar?"*
- *"Does the claimed project or reference match anything active for this mailbox owner?"*

---

## Privacy & Safety Guarantees

A2A integration is **disabled by default** and enforces strict boundaries:

1. **Strictly per-mailbox isolation:** Agents are bound per mailbox (`[mailboxes.<label>.a2a.<agent>]` in `config/instance.toml` or `[a2a.<agent>]` in `config/mailboxes/<label>.toml`). In multi-mailbox family or team setups, one member's personal agent never receives context from another member's mailbox.
2. **Two explicit privacy tiers:**
   - **`entity_only` *(default)*:** Zero PII. Sends only a scrubbed question (invisible Unicode, raw URLs, email addresses, and IBAN-like strings removed) plus non-PII entities (`sender_domain`, `claimed_org`, `category`, `asks_for`, `signal_codes`, and compact passive RDAP/DNS/Certificate Transparency posture). Never sends `from_addr`, `subject`, `body_excerpt`, attachments, or IBANs.
   - **`trusted_local_excerpt` *(explicit opt-in for self-hosted personal agents)*:** Adds a bounded `excerpt_context` (`from_addr` ≤ 120 chars, `subject` ≤ 160 chars, `body_excerpt` ≤ 1,200 chars with invisible text stripped) so a self-hosted personal assistant can match order numbers, appointments, or project names. Still never sends raw MIME, attachments, or credentials.
3. **Advisory-only authority (never weakens security floors):** Every A2A response is marked `advisory_only: true`, stripped of invisible Unicode, and isolated inside randomized untrusted delimiters before the Investigator reads it. An external or personal agent provides helpful real-world context, but it can **never** weaken a hard deterministic rule (`final = max(model_verdict, rule_floor)`) or override required IBAN verification.
4. **Hardened, fail-open transport & daily quotas:**
   - HTTP `POST` without redirects, bounded timeouts (`0.5`–`30.0s`, default `10.0s`), and a 64 KB response size limit.
   - Optional Bearer auth resolves exclusively from an environment variable (`token_env`); inline secret keys (`token`, `api_key`, `secret`, `password`, `bearer`) are rejected at startup.
   - Atomic per-mailbox, per-agent daily call quotas are enforced in PostgreSQL (default `20`/day, configurable `0`–`500`).
   - Network timeouts, errors, quota limits, or malformed answers fail open cleanly without delaying mail delivery or stopping investigation.

---

## Configuration

### 1. Enable A2A in `config/instance.toml`

Enable the feature flag and configure one or more agents under each mailbox that should use them:

```toml
[features]
investigator_harness = true
a2a_agents = true

# Per-mailbox personal agent (self-hosted over LAN/Tailscale/Docker network)
[mailboxes.primary.a2a.personal]
endpoint = "http://personal-agent.internal:8080/a2a"
token_env = "DOKIMASIA_A2A_PERSONAL_TOKEN"
privacy_tier = "trusted_local_excerpt"   # explicit opt-in for your own local personal agent
timeout_s = 10.0
daily_budget = 20

# Optional external specialist agent using the zero-PII default tier
# [mailboxes.primary.a2a.threat_intel]
# endpoint = "https://specialist.example/a2a"
# token_env = "DOKIMASIA_A2A_SPECIALIST_TOKEN"
# privacy_tier = "entity_only"           # default if omitted
# timeout_s = 8.0
# daily_budget = 15
```

Add any referenced Bearer token environment variable to `.env` (never inline in TOML):

```bash
DOKIMASIA_A2A_PERSONAL_TOKEN=replace-with-random-shared-bearer-token
```

Then regenerate the scoped service environment and egress allowlist, and recreate `egress-proxy` and `dokimasia`:

```bash
python3 -m dokimasia.service_env
docker compose up -d egress-proxy dokimasia
```

> **Per-mailbox TOML alternative:** You can also define `[a2a.<agent_name>]` inside `config/mailboxes/<label>.toml`. When `config/instance.toml` is present, `[features].a2a_agents = true` must still be enabled for A2A calls to run.

### Configuration Reference

| Key | Required | Default | Rules |
|---|---|---|---|
| `endpoint` | Yes | — | `http://` or `https://` URL with hostname, no whitespace, no embedded credentials (`user:pass@`) |
| `token_env` | No | `""` | Environment variable name holding the `Authorization: Bearer` token (never put raw secrets in TOML) |
| `privacy_tier` | No | `"entity_only"` | `"entity_only"` (zero PII) or `"trusted_local_excerpt"` (bounded sender/subject/excerpt) |
| `timeout_s` | No | `10.0` | `0.5` to `30.0` seconds |
| `daily_budget` | No | `20` | Integer `0` to `500` calls per mailbox per day (`0` disables calls) |

Agent names (`<agent_name>`) must match `[a-z0-9][a-z0-9_-]{0,31}`.

---

## Wire Protocol (JSON-RPC 2.0 `SendMessage`)

Dokimasia sends an HTTP `POST` with `Content-Type: application/json`, `User-Agent: dokimasia-a2a/1.0`, and optional `Authorization: Bearer <token>` containing a standard A2A JSON-RPC 2.0 `SendMessage` request:

```json
{
  "jsonrpc": "2.0",
  "id": "a1b2c3d4...",
  "method": "SendMessage",
  "params": {
    "message": {
      "messageId": "e5f6a7b8...",
      "role": "ROLE_USER",
      "parts": [
        {
          "text": "Dokimasia advisory question (read-only; answer concisely with factual context only): Does the user expect an invoice or shipment from Example Logistics?",
          "mediaType": "text/plain"
        },
        {
          "data": {
            "protocol": "dokimasia.a2a.v1",
            "privacy_tier": "entity_only",
            "advisory_only": true,
            "question": "Does the user expect an invoice or shipment from Example Logistics?",
            "entities": {
              "sender_domain": "example-logistics.example",
              "claimed_org": "Example Logistics",
              "category": "invoice",
              "asks_for": ["payment"],
              "signal_codes": ["new_iban_unanchored"],
              "passive_intel": {
                "domain": "example-logistics.example",
                "young_domain": false,
                "rdap": { "status": "ok", "age_days": 1420, "young": false },
                "dns": { "status": "ok", "has_mx": true, "has_spf": true, "has_dmarc": true, "dmarc_policy": "reject" }
              }
            }
          },
          "mediaType": "application/json"
        }
      ]
    }
  }
}
```

When `privacy_tier = "trusted_local_excerpt"` is explicitly enabled for a self-hosted personal agent, the `data` object also includes:

```json
"excerpt_context": {
  "from_addr": "billing@example-logistics.example",
  "subject": "Invoice #4821 — Warehouse delivery",
  "body_excerpt": "Bounded plain-text excerpt (max 1,200 chars, invisible Unicode stripped)..."
}
```

### Accepted Response Shapes

Your personal or specialist agent may return any standard A2A JSON-RPC 2.0 result shape (up to 64 KB):

- **A2A Task with artifacts (`result.artifacts[*].parts`)** or **status message (`result.status.message.parts` / `result.message.parts`)** containing `text` or `data` parts (`answer`, `summary`, `text`, or `message`).
- **Simple JSON-RPC result** (`result.answer`, `result.summary`, or `result.text`).
- **Optional `risk_hint`:** `"low"`, `"medium"`, `"high"`, or `"unknown"` (anywhere on `result`, `artifact`, `status`, or a `data` part).

Example minimal personal-agent response:

```json
{
  "jsonrpc": "2.0",
  "id": "a1b2c3d4...",
  "result": {
    "status": {
      "state": "completed",
      "message": {
        "role": "ROLE_AGENT",
        "parts": [
          {
            "type": "data",
            "data": {
              "answer": "Found a matching calendar entry and note from 2 days ago for a delivery from Example Logistics (order #4821).",
              "risk_hint": "low"
            }
          }
        ]
      }
    }
  }
}
```

Answers are capped at 2,000 characters, stripped of invisible characters, isolated inside untrusted delimiters, and logged in the investigation audit trail alongside per-mailbox usage stats in the portal.

---

## See Also

- [**Architecture (`docs/architecture.md`)**](architecture.md) — Background Investigator tools and execution guardrails
- [**Agent Harness Design (`docs/target-architecture-agent-harness.md`)**](target-architecture-agent-harness.md) — Full design principles and privacy boundaries
- [**Threat Model (`docs/threat-model.md`)**](threat-model.md) — A2A trust boundary, prompt-injection defense, and non-lowerable floors
