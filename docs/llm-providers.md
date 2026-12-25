# LLM Models & Provider Guide

Dokimasia works with any **OpenAI-compatible Chat Completions API** (`/v1/chat/completions` supporting JSON output) — cloud-hosted or 100% local. Deterministic rules, baselines, and authenticated self-mail skips handle routine mail at zero token cost, so pairing the right model to each stage keeps triage fast and affordable.

---

## 1. Two-Tier Model Architecture

Configure both tiers in `config/mailboxes/<label>.toml`:

| Workload | Config / Env | Traffic Share | Ideal Model Class |
|---|---|---|---|
| **Fast Intake Triage** | `[llm]` | ~100% of non-skipped mail | Fast, low-cost non-reasoning chat model (`< 2s`, strict JSON, reliable `en`/`nl`/`de`) |
| **Deep Investigation** | `[investigator_llm]` *(unset fields inherit `[llm]`)* | ~5–15% uncertain / pivot slice | Reasoning or frontier model (up to 8–10 steps across **10 read-only tools**) |
| **Semantic Tactic Memory** *(optional)* | `DOKIMASIA_RELATION_LIVE_KEY` / `DEEPINFRA_API_KEY` | Cold/flagged/drifting mail | `BAAI/bge-m3` embeddings (`1024`-d, 1.5s fail-open) |
| **Batch Intent Labeling** *(optional, `ops`)* | `DOKIMASIA_RELATION_LABEL_*` | Unmatched headers only (4/hr, 48/day) | Fast JSON model (default: `deepseek-v4-flash`) |

---

## 2. Recommended Setups

| Profile | `[llm]` (Fast Intake) | `[investigator_llm]` (Deep Investigation) |
|---|---|---|
| **Two-tier cloud (Recommended)** | Fast non-reasoning or `"low"`-effort flash model (`deepseek-v4.1-flash`, `gpt-4o-mini`) | Distinct model family reasoning model (`reasoning_effort = "medium"`/`"high"`, `max_tokens = 0`, `temperature = "omit"`) |
| **Simple single-model cloud** | One fast model (`gpt-4o-mini`, `deepseek-v4.1-flash`) | *(Omit — inherits `[llm]`)* |
| **100% local / zero egress** | Local Ollama / vLLM 8B–14B (`qwen3:14b`) | Local 24B–32B+ *(or omit)* |
| **Single gateway key** | Fast flash model on OpenRouter or LiteLLM | Distinct frontier model on OpenRouter or LiteLLM |

> **Tip:** Use a **different model family** for `[investigator_llm]` than `[llm]` to avoid correlated blind spots on prompt injections, impersonation, and Dutch/German phrasing.

---

## 3. Provider Comparison

| Provider | OpenAI-compatible `base_url` | Typical `key_env` | Notes |
|---|---|---|---|
| **Ollama Cloud** | `https://ollama.com/v1` | `OLLAMA_API_KEY` | Fast open-weight models (`deepseek-v4.1-flash`, Qwen, GLM) |
| **OpenAI** | `https://api.openai.com/v1` | `OPENAI_API_KEY` | Automatic prefix caching, strong JSON and multilingual support |
| **OpenRouter** | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Mix distinct model families under one key; supports ZDR routing |
| **DeepInfra** | `https://api.deepinfra.com/v1/openai` | `DEEPINFRA_API_KEY` | Low-cost open-weight models plus `BAAI/bge-m3` embeddings |
| **Local Ollama / vLLM** | `http://<lan-ip-or-service>:11434/v1` | `OLLAMA_API_KEY` *(dummy value)* | **Zero third-party egress** (use a routable LAN IP or Compose service name — `127.0.0.1` inside containers refers to the container itself) |
| **LiteLLM Proxy** | `http://litellm:4000/v1` | `LITELLM_API_KEY` | Centralizes keys, spend caps, and fallback providers |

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
max_body_chars = 6000
max_tokens = 0                         # safe if "low" emits thinking tokens (or 2000 with "none")
reasoning_effort = "low"               # set "none" or "low" explicitly on hybrid models
temperature = 0.0

[investigator_llm]
# Inherits base_url / key_env from [llm] unless overridden
model = "glm-5.4"                      # or e.g. "openai/gpt-6.1-sol" via OpenRouter
timeout = 180
max_tokens = 0                         # prevent thinking tokens from truncating JSON
reasoning_effort = "high"              # "low" | "medium" | "high"
temperature = "omit"                   # omit for reasoning endpoints that reject temperature
max_steps = 8                          # up to 10
wall_clock_s = 300.0                   # job leases scale automatically above wall_clock_s
```

### Example B — OpenAI Direct

```toml
[llm]
base_url = "https://api.openai.com/v1"
model = "gpt-4o-mini"
key_env = "OPENAI_API_KEY"
timeout = 45
max_body_chars = 6000
max_tokens = 2000
temperature = 0.0

[investigator_llm]
model = "o4-mini"
timeout = 180
max_tokens = 0
reasoning_effort = "medium"
temperature = "omit"
max_steps = 8
wall_clock_s = 300.0
```

### Example C — 100% Local Ollama (Zero Egress)

```toml
[llm]
base_url = "http://192.168.1.50:11434/v1"   # routable LAN IP or Compose service name
model = "qwen3:14b"
key_env = "OLLAMA_API_KEY"                  # set OLLAMA_API_KEY=ollama in .env
timeout = 90
max_body_chars = 6000
max_tokens = 2000
temperature = 0.0

# [investigator_llm]
# model = "qwen3:32b"
# timeout = 180
# max_tokens = 0
# max_steps = 6
# wall_clock_s = 300.0
```

---

## 5. Tuning Tips & Common Pitfalls

1. **Keep `[llm]` fast and non-reasoning:** Hybrid models like `deepseek-v4.1-flash-1214` default to `high` thinking if `reasoning_effort` is omitted — set `reasoning_effort = "none"` or `"low"` explicitly in `[llm]`.
2. **Use `max_tokens = 0` and `temperature = "omit"` in `[investigator_llm]`:** Hidden thinking tokens count toward `max_tokens` and can truncate JSON (`finish_reason = "length"`). Start `reasoning_effort` at `"medium"` or `"high"` (`"max"`/`"xhigh"` can time out or fail on some proxies).
3. **Cross-family diversity & low hallucination matter most:** The Investigator runs a sequential one-JSON-object-per-turn loop and can clear soft warnings in the portal — pick low-hallucination models over pure coding-benchmark rank.
4. **Prompt caching & local sizing:** Providers with prefix caching cut input cost significantly. For local models, **8B–14B (Q4_K_M+)** is the practical floor for `[llm]` (especially for `nl`/`de` accuracy), and **24B–32B+** for `[investigator_llm]`. Test new models in `mode = "dark"` for 24–48 hours first.
5. **Why not classification-only models?** They cannot output structured explanations, claimed orgs, or parsed invoice fields, nor drive multi-step tool calls.

---

## 6. Optional Lanes: Tactic Memory & Batch Intent Labeling

- **Semantic Tactic Memory (`BAAI/bge-m3`):** Set `DOKIMASIA_RELATION_LIVE_KEY` (or `DEEPINFRA_API_KEY`) in `.env` and `[features].tactic_memory = true` (1.5s fail-open timeout; skips routine mail).
- **Batch Intent Labeling (`ops`):** Only unmatched headers use this optional lane when `DOKIMASIA_RELATION_LABEL_BASE` and `DOKIMASIA_RELATION_LABEL_KEY` are set in `.env` (4/hr, 48/day cap; see `.env.example` / `deploy/env/ops`).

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
- **HTTP `400` on `temperature`:** Set `temperature = "omit"`.
- **Local Ollama fails (`OLLAMA_API_KEY not found` or `egress failure`):** Set `OLLAMA_API_KEY=ollama` in `.env`, use a routable LAN IP/service hostname (not `127.0.0.1`), run `python3 -m dokimasia.service_env`, and recreate `egress-proxy dokimasia ops`.
- **Investigation timeouts:** Lower `reasoning_effort` to `"medium"` or raise `timeout` and `wall_clock_s`.
