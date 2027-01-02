# LLM Models & Provider Guide

Dokimasia works with any **OpenAI-compatible Chat Completions API** (`/v1/chat/completions`) and natively with the **Anthropic Messages API** (`/v1/messages`) — cloud-hosted or 100% local. Deterministic rules, baselines, and authenticated self-mail skips handle routine mail at zero token cost, so pairing the right model to each stage keeps triage fast and affordable.

---

## 1. Two-Tier Model Architecture

Configure both tiers in `config/mailboxes/<label>.toml`:

| Workload | Config / Env | Traffic Share | Ideal Model Class |
|---|---|---|---|
| **Fast Intake Triage** | `[llm]` | ~100% of non-skipped mail | Fast, low-cost non-reasoning chat model (`< 2s`, strict JSON, reliable `en`/`nl`/`de`/`fr`) |
| **Deep Investigation** | `[investigator_llm]` *(unset fields inherit `[llm]`)* | ~5–15% uncertain / pivot slice | Reasoning or frontier model (up to 8–10 steps across **11 read-only tools**) |
| **Semantic Tactic Memory** *(optional)* | `DOKIMASIA_RELATION_LIVE_KEY` / `DEEPINFRA_API_KEY` | Cold/flagged/drifting mail | `BAAI/bge-m3` embeddings (`1024`-d, 1.5s fail-open) |
| **Batch Intent Labeling** *(optional, `ops`)* | `DOKIMASIA_RELATION_LABEL_*` | Unmatched headers only (4/hr, 48/day) | Fast JSON model (default: `deepseek-v4-flash`) |

---

## 2. Recommended Setups

| Profile | `[llm]` (Fast Intake) | `[investigator_llm]` (Deep Investigation) |
|---|---|---|
| **Two-tier cloud (Recommended)** | Fast non-reasoning or `"low"`-effort flash model (`deepseek-v4.1-flash`, `gpt-4o-mini`, `claude-haiku-4-5`) | Distinct model family reasoning model (`claude-sonnet-4-6`, `o4-mini`, `glm-5.4` with `reasoning_effort = "medium"`/`"high"`, `max_tokens = 0`, `temperature = "omit"`) |
| **Simple single-model cloud** | One fast model (`gpt-4o-mini`, `deepseek-v4.1-flash`, `claude-haiku-4-5`) | *(Omit — inherits `[llm]`)* |
| **100% local / zero egress** | Local Ollama / vLLM 8B–14B (`qwen3:14b`) | Local 24B–32B+ *(or omit)* |
| **Single gateway key** | Fast flash model on OpenRouter or LiteLLM | Distinct frontier model on OpenRouter or LiteLLM |

> **Tip:** Use a **different model family** for `[investigator_llm]` than `[llm]` to avoid correlated blind spots on prompt injections, impersonation, and Dutch, German, and French phrasing.

---

## 3. Provider Comparison

| Provider | `base_url` | Typical `key_env` | Notes |
|---|---|---|---|
| **Ollama Cloud** | `https://ollama.com/v1` | `OLLAMA_API_KEY` | Fast open-weight models (`deepseek-v4.1-flash`, Qwen, GLM) |
| **OpenAI** | `https://api.openai.com/v1` | `OPENAI_API_KEY` | Automatic prefix caching, strong JSON and multilingual support |
| **Anthropic (Claude API)** | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` | Native `/v1/messages` auto-detected (`api_format = "auto"`) with ephemeral system-prompt caching. Supports **Anthropic Console Developer API keys** (including monthly API credits from Max/Ultra/Team plans); **Claude.ai / Claude Code subscription OAuth logins are NOT supported** |
| **OpenRouter** | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Mix distinct model families under one key; supports ZDR routing |
| **DeepInfra** | `https://api.deepinfra.com/v1/openai` | `DEEPINFRA_API_KEY` | Low-cost open-weight models plus `BAAI/bge-m3` embeddings |
| **Local Ollama / vLLM** | `http://<lan-ip-or-service>:11434/v1` | `OLLAMA_API_KEY` *(dummy value)* | **Zero third-party egress** (use a routable LAN IP or Compose service name — `127.0.0.1` inside containers refers to the container itself) |
| **LiteLLM Proxy** | `http://litellm:4000/v1` | `LITELLM_API_KEY` | Centralizes keys, spend caps, and fallback providers (set `api_format = "anthropic"` for self-hosted Anthropic-compatible gateways) |

After adding or changing any LLM or embedding URL, regenerate the egress allowlist and recreate `egress-proxy` plus affected services:

```bash
python3 -m dokimasia.service_env
docker compose up -d egress-proxy dokimasia ops
```

---

## 4. Configuration Examples

Place in `config/mailboxes/primary.toml` (store secrets only in `.env`):

### Example A — Recommended Two-Tier Cloud Split

```toml
[llm]
base_url = "https://ollama.com/v1"
model = "deepseek-v4.1-flash"
key_env = "OLLAMA_API_KEY"
timeout = 45
max_body_chars = 24000                 # default; lower for tighter context/token budgets
max_tokens = 0                         # safe if "low" emits thinking tokens (or 2000 with "none")
reasoning_effort = "low"               # set "none" or "low" explicitly on hybrid models
temperature = 0.0

[investigator_llm]
# Inherits base_url / key_env from [llm] unless overridden
model = "glm-5.4"                      # or e.g. "openai/gpt-6.1-sol" via OpenRouter
timeout = 180
max_body_chars = 48000                 # default Stage-2 budget; tails fetched via read_email_body_segment
max_tokens = 0                         # prevent thinking tokens from truncating JSON
reasoning_effort = "high"              # "low" | "medium" | "high"
temperature = "omit"                   # omit for reasoning endpoints that reject temperature
max_steps = 8                          # up to 10
wall_clock_s = 300.0                   # job leases scale automatically above wall_clock_s
# concurrency = 1                      # per-mailbox Stage-2 workers (1..4; default 1 — each mailbox runs in parallel)
```

### Example B — OpenAI Direct

```toml
[llm]
base_url = "https://api.openai.com/v1"
model = "gpt-4o-mini"
key_env = "OPENAI_API_KEY"
timeout = 45
max_body_chars = 24000
max_tokens = 2000
temperature = 0.0

[investigator_llm]
model = "o4-mini"
timeout = 180
max_body_chars = 48000
max_tokens = 0
reasoning_effort = "medium"
temperature = "omit"
max_steps = 8
wall_clock_s = 300.0
```

### Example C — Anthropic Claude API (Mixed-Provider or All-Anthropic)

Uses an **Anthropic Console Developer API key** (`ANTHROPIC_API_KEY`, including monthly API credits from Max/Ultra/Team plans). Claude.ai and Claude Code subscription OAuth logins are not supported.

```toml
[llm]
# Fast intake (OpenAI, Ollama, or Anthropic Haiku)
base_url = "https://api.anthropic.com/v1"
model = "claude-haiku-4-5"
key_env = "ANTHROPIC_API_KEY"
timeout = 45
max_body_chars = 24000
max_tokens = 2000
temperature = "omit"                   # recommended (auto-omitted when unset on Anthropic)

[investigator_llm]
# Can also pair a non-Anthropic [llm] above with Anthropic [investigator_llm] below
base_url = "https://api.anthropic.com/v1"
model = "claude-sonnet-4-6"
key_env = "ANTHROPIC_API_KEY"
# api_format = "auto"                  # auto-detects api.anthropic.com or */messages; set "anthropic" for custom gateways
timeout = 180
max_body_chars = 48000
max_tokens = 0                         # sends 4096 and bumps to 8192/16384 on truncation retry
reasoning_effort = "medium"            # maps to adaptive thinking + output_config.effort (omits temperature)
temperature = "omit"
max_steps = 8
wall_clock_s = 300.0
```

### Example D — 100% Local Ollama (Zero Egress)

```toml
[llm]
base_url = "http://192.168.1.50:11434/v1"   # routable LAN IP or Compose service name
model = "qwen3:14b"
key_env = "OLLAMA_API_KEY"                  # set OLLAMA_API_KEY=ollama in .env
timeout = 90
max_body_chars = 24000                      # or lower (e.g. 8000–12000) for small-context local models
max_tokens = 2000
temperature = 0.0

# [investigator_llm]
# model = "qwen3:32b"
# timeout = 180
# max_body_chars = 48000
# max_tokens = 0
# max_steps = 6
# wall_clock_s = 300.0
# concurrency = 1
```

---

## 5. Tuning Tips & Body Size Limits

1. **Body size limits (`max_body_chars`) and over-limit behavior:** When neither section sets `max_body_chars`, Stage 1 defaults to **`24,000` characters** (`[llm].max_body_chars`) and Stage 2 defaults to **`48,000` characters** (`[investigator_llm].max_body_chars`) against a `131,072`-character deterministic body scan ceiling (valid range `1..131072`). If you set `[llm].max_body_chars` explicitly (for example, to accommodate a small-context local model or tighter data-sharing bound) and omit `[investigator_llm].max_body_chars`, Stage 2 preserves your explicit `[llm].max_body_chars` cap verbatim; set `[investigator_llm].max_body_chars` explicitly if you want a larger Stage-2 budget. Whenever a message exceeds `[llm].max_body_chars`, Dokimasia never silently truncates and clears it: Stage 1 records `body_truncated_phase1` (`inspection_incomplete`) and routes the message to Stage 2, where the Investigator can inspect remaining body ranges via `read_email_body_segment`. Clearance is permitted only after contiguous `[0, total_chars)` coverage is confirmed; if any tail remains unread or exceeds the deterministic scan ceiling, the message stays fail-closed for human review.
2. **Keep `[llm]` fast and non-reasoning:** Hybrid models like `deepseek-v4.1-flash-1214` default to `high` thinking if `reasoning_effort` is omitted — set `reasoning_effort = "none"` or `"low"` explicitly in `[llm]`.
3. **Use `max_tokens = 0` and `temperature = "omit"` in `[investigator_llm]`:** Hidden thinking tokens count toward `max_tokens` and can truncate JSON (`finish_reason = "length"` / `stop_reason = "max_tokens"`). Start `reasoning_effort` at `"medium"` or `"high"` (`"max"`/`"xhigh"` can time out or fail on some proxies). On Anthropic endpoints, `reasoning_effort` (`"low"`..`"max"`, `"minimal"` -> `"low"`) enables `thinking: {"type": "adaptive"}` + `output_config.effort` and automatically omits `temperature`; `"none"` sends `thinking: {"type": "disabled"}`.
4. **Cross-family diversity & low hallucination matter most:** The Investigator runs a sequential one-JSON-object-per-turn loop and can clear soft warnings in the portal — pick low-hallucination models over pure coding-benchmark rank.
5. **Per-mailbox Stage-2 concurrency (`[investigator_llm].concurrency`):** Defaults to **`1`** read-only Investigator thread per mailbox (so a 3-mailbox deployment naturally runs up to 3 Stage-2 investigations in parallel across mailboxes). Operators with higher upstream inference session limits can raise `concurrency` up to `4` per mailbox; all IMAP mutations remain single-writer through `investigator_outbox`.
6. **Prompt caching & local sizing:** Providers with prefix caching (OpenAI automatic caching and Anthropic ephemeral system-prompt caching built into Dokimasia) cut input cost significantly. For local models, **8B–14B (Q4_K_M+)** is the practical floor for `[llm]` (especially for `nl`/`de`/`fr` accuracy), and **24B–32B+** for `[investigator_llm]`. Test new models in `mode = "dark"` for 24–48 hours first.
7. **Why not classification-only models?** They cannot output structured explanations, claimed orgs, or parsed invoice fields, nor drive multi-step tool calls.

---

## 6. Optional Lanes: Tactic Memory & Batch Intent Labeling

- **Semantic Tactic Memory (`BAAI/bge-m3`):** Set `DOKIMASIA_RELATION_LIVE_KEY` (or `DEEPINFRA_API_KEY`) in `.env` and `[features].tactic_memory = true` (1.5s fail-open timeout; skips routine mail).
- **Batch Intent Labeling (`ops`):** Only unmatched headers use this optional lane when `DOKIMASIA_RELATION_LABEL_BASE` and `DOKIMASIA_RELATION_LABEL_KEY` are set in `.env` (4/hr, 48/day cap; see `.env.example` / `deploy/env/ops`). Supports both OpenAI-compatible and Anthropic Messages endpoints (auto-detected from URL or via `DOKIMASIA_RELATION_LABEL_API_FORMAT`).

---

## 7. Rough Monthly Cost Expectations

Assuming ~2,000 input + ~180 output tokens/email, ~10% reaching Stage 2 (~4 steps), fast flash `[llm]`, and frontier reasoning `[investigator_llm]`:

| Mail volume / mailbox | Emails / month | Fast Intake (`[llm]`) | Deep Investigation (~10%) | Typical total |
|---|---:|---:|---:|---:|
| Light personal (~30/day) | ~900 | ~$0.40 – $0.80 | ~$0.30 – $1.50 | **~$1 – $2 / mo** |
| Active personal (~100/day) | ~3,000 | ~$1.20 – $2.50 | ~$1.00 – $5.00 | **~$2 – $8 / mo** |
| Heavy / small-team (~300/day) | ~9,000 | ~$3.50 – $7.50 | ~$3.00 – $15.00 | **~$7 – $23 / mo** |
| Local Ollama / vLLM | Any | $0 API | $0 API | **Hardware only** |

---

## Response Validation & Troubleshooting

Dokimasia enforces a 2 MiB HTTP response limit, 262,144-char answer limit, and strict single-object JSON validation (`verdict`, finite `confidence` `0..1`, boolean flags). On malformed replies (`Model response invalid` in the portal), Dokimasia falls back to a zero-confidence review recommendation while preserving independent rule/payment evidence.

- **Truncated JSON (`max_tokens`):** Set `max_tokens = 0` in `[investigator_llm]` or use a non-reasoning model in `[llm]`.
- **HTTP `400` on `temperature`:** Set `temperature = "omit"` (auto-omitted when unset on Anthropic endpoints).
- **Local Ollama fails (`OLLAMA_API_KEY not found` or `egress failure`):** Set `OLLAMA_API_KEY=ollama` in `.env`, use a routable LAN IP/service hostname (not `127.0.0.1`), run `python3 -m dokimasia.service_env`, and recreate `egress-proxy dokimasia ops`.
- **Investigation timeouts:** Lower `reasoning_effort` to `"medium"` or raise `timeout` and `wall_clock_s`. Queued Stage-2 jobs waiting behind an active worker are not expired by queue wait time alone; raise `[investigator_llm].concurrency` (up to `4`) only if your upstream provider supports additional parallel sessions per mailbox.
