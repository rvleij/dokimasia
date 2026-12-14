# LLM Models & Provider Guide

Dokimasia works with any **OpenAI-compatible Chat Completions API** (`/v1/chat/completions` supporting JSON output) — cloud or 100% local. Because deterministic rules, behavioral baselines, and authenticated self-mail skips already handle a large share of email security checks at zero token cost, choosing the **right model tier for each lane** matters far more than buying the most expensive model for every email.

This guide covers:
- How Dokimasia splits work across **Phase 1 (`[llm]`)** and **Phase 2 (`[investigator_llm]`)**
- Recommended setups (budget cloud, two-tier accuracy split, 100% local zero-egress)
- Provider comparison and copy-paste TOML snippets
- Practical tips, reasoning-model pitfalls, and rough monthly cost expectations
- Optional embedding and Relation v2 labeling configuration

---

## 1. How Dokimasia Uses Models (Two-Tier Architecture)

Every mailbox configuration (`config/mailboxes/<label>.toml`) supports an optional two-tier split:

| Lane | Config section / env | Traffic share | What it must do well | Ideal model class |
|---|---|---|---|---|
| **Phase-1 Triage** | `[llm]` | ~100% of non-skipped mail | Fast (`< 2s`), strict JSON schema (`verdict`, `category`, `asks_for`, `claimed_org`, `bill` fields, localized `reasons`), solid `en`/`nl`/`de` comprehension | **Fast, low-cost non-reasoning chat model** (or reasoning disabled/minimal) |
| **Phase-2 Async Investigator & Second Opinion** | `[investigator_llm]` *(inherits unset fields from `[llm]`)* | ~5–15% (Doubt/Pivot slice + soft-flag second opinions) | Multi-step tool planning (up to 8–10 read-only steps across 9 tools), prompt-injection resilience, nuanced BEC/VEC & thread-hijack judgment, clear localized explanations | **Strong reasoning or frontier general model** |
| **Semantic Tactic Memory & Shape Embeddings** *(optional)* | `DOKIMASIA_RELATION_LIVE_KEY` / `DEEPINFRA_API_KEY` | Cold, flagged, or drifting mail (skipped on bulk/own-domain/routine mail) | Dense 1024-d multilingual vectors (`BAAI/bge-m3`) for `pgvector` similarity; 1.5s fail-open budget | **Dedicated embedding model (`BAAI/bge-m3`)** |
| **Relation v2 Batch Intent Labeling** *(optional, `ops`)* | `DOKIMASIA_RELATION_LABEL_*` | Only headers unmatched by deterministic `taxonomy.rule_intent()` rules (capped at 4/hr, 48/day) | Batched 15-intent header classification (up to 16 messages per call) with strict JSON | **Fast, cheap JSON model** (default: `deepseek-v4-flash`) |

> **Why Dokimasia is already token-efficient:**
> 1. `[skip_review].addresses` (strictly gated on authenticated `smtp.auth=`) skips trusted internal/monitoring mail completely.
> 2. Deterministic checks (`signals.py`, `conversation.py`, `campaign_metadata.py`, `detection_packs.py`, `taxonomy.py`) run locally for zero tokens and enforce `final = max(model_verdict, rule_floor)`.
> 3. Prompt inputs are strictly bounded (`max_body_chars = 6000`, `max_links = 25`, OCR excerpts capped at 2,000 chars, compact relation blocks).
> 4. When `second_opinion_ai` clears a soft Phase-1 flag inline, Dokimasia re-evaluates the Doubt Gate so it does not enqueue a redundant Async Investigator job.

---

## 2. Recommended Setups at a Glance

| Profile | `[llm]` (Phase 1 — 100% of mail) | `[investigator_llm]` (Phase 2 — ~5–15%) | Best for |
|---|---|---|---|
| **Two-tier cloud (Recommended)** | Fast, inexpensive flash model (e.g. `deepseek-v4.1-flash`, `gpt-4o-mini`, Gemini Flash / Flash-Lite, Claude Haiku via OpenRouter) | Frontier reasoning model (`reasoning_effort = "medium"` or `"high"`, `max_tokens = 0`, `temperature = "omit"`) | Best balance of `< 2s` inbox speed, low monthly cost, and deep BEC/VEC accuracy |
| **Simple single-model cloud** | One strong fast model (e.g. `deepseek-v4.1-flash` or `gpt-4o-mini`) | *(Omit `[investigator_llm]` — inherits `[llm]`)* | Quickest 5-minute setup; easy to add `[investigator_llm]` later without migrations |
| **100% local / zero egress** | Local Ollama / vLLM 8B–14B instruct model (e.g. Qwen 2.5/3 14B, Llama 3.1/3.3 8B+ Q4/Q8) | Local 24B–32B+ instruct/reasoning model (or omit to share `[llm]`) | Full data sovereignty — email text never leaves your LAN |
| **Multi-provider via gateway** | Any fast flash model on OpenRouter or self-hosted LiteLLM | Any frontier reasoning model on OpenRouter or LiteLLM | One API key (`OPENROUTER_API_KEY` or `LITELLM_API_KEY`) across both tiers |

---

## 3. Provider Comparison

| Provider | OpenAI-compatible `base_url` | Typical `key_env` | Prompt caching | Privacy / egress notes | Good fit for |
|---|---|---|---|---|---|
| **Ollama Cloud** | `https://ollama.com/v1` | `OLLAMA_API_KEY` | Provider-dependent | Cloud API; check current provider data-retention policy | Fast open-weight models (`deepseek-v4.1-flash`, Qwen, GLM) with simple setup |
| **OpenAI** | `https://api.openai.com/v1` | `OPENAI_API_KEY` | Automatic prefix caching | API data not used for training by default; ZDR available on eligible plans | Reliable JSON mode, strong multilingual support, reasoning models for Phase 2 |
| **OpenRouter** | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Passed through on supported upstream routes | Supports ZDR / provider-allowlist routing policies in dashboard | Mixing a cheap Phase-1 model and a frontier Phase-2 model under one key |
| **DeepInfra** | `https://api.deepinfra.com/v1/openai` | `DEEPINFRA_API_KEY` | Model/route dependent | Cloud open-weight inference; also hosts `BAAI/bge-m3` embeddings | Low-cost open-weight models + optional tactic-memory embeddings |
| **Local Ollama / vLLM** | `http://host.docker.internal:11434/v1` *(or LAN/container URL)* | `OLLAMA_API_KEY` *(set any non-empty dummy value in `.env`)* | Local KV-cache reuse (vLLM/SGLang prefix caching) | **Zero third-party egress** (combine with local SearXNG if using web verify) | Homelabs with an NVIDIA/AMD GPU or Apple Silicon host |
| **LiteLLM Proxy** | `http://litellm:4000/v1` | `LITELLM_API_KEY` | Depends on upstream | Centralizes keys, spend caps, and model aliases across mailboxes | Multi-mailbox / family / small-team setups |

> **Privacy reminder:** Dokimasia sends bounded email metadata, links, and up to `max_body_chars` (default `6000`) of body text to your configured `[llm]` and `[investigator_llm]` endpoints — never raw attachments or unrelated mailboxes. Check your chosen provider's zero-data-retention (ZDR) and training opt-out policies, or run local Ollama/vLLM if you require zero third-party egress.

---

## 4. Copy-Paste Configuration Examples

All snippets go in `config/mailboxes/primary.toml` (remember: **never** put raw API keys in TOML — reference env var names via `key_env` and place the actual key in `.env`).

### Example A — Recommended Two-Tier Cloud Split (Ollama Cloud / OpenRouter / Mixed Providers)

Use a fast, cheap non-reasoning model for every incoming email (`[llm]`) and reserve a stronger reasoning model for the ~5–15% Doubt/Pivot slice (`[investigator_llm]`):

```toml
[llm]
base_url = "https://ollama.com/v1"
model = "deepseek-v4.1-flash"
key_env = "OLLAMA_API_KEY"
timeout = 45
max_body_chars = 6000
max_tokens = 2000
temperature = 0.0

[investigator_llm]
# Inherits base_url / key_env from [llm] unless overridden here.
# You can also point [investigator_llm] at a different provider and key_env (e.g. OpenRouter).
model = "glm-5.4"                      # or e.g. "openai/gpt-6.1-sol" via OpenRouter
timeout = 180
max_tokens = 0                         # 0 = omit cap so hidden thinking tokens never truncate JSON
reasoning_effort = "high"              # "low" | "medium" | "high"
temperature = "omit"                   # omits temperature for reasoning endpoints that reject it
max_steps = 8                          # hard cap is 10
wall_clock_s = 300.0                   # worker leases & stale-hold timers scale above this automatically
```

### Example B — OpenAI Direct (Single-Key Two-Tier)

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
# Inherits base_url and key_env from [llm]
model = "o4-mini"                      # or your preferred OpenAI reasoning model
timeout = 180
max_tokens = 0
reasoning_effort = "medium"
temperature = "omit"
max_steps = 8
wall_clock_s = 300.0
```

### Example C — 100% Local Ollama (Zero Third-Party Egress)

```toml
[llm]
base_url = "http://host.docker.internal:11434/v1"
model = "qwen3:14b"
key_env = "OLLAMA_API_KEY"
timeout = 90                           # give local GPUs / CPU offload extra headroom
max_body_chars = 6000
max_tokens = 2000
temperature = 0.0

# Optional larger local model for Phase-2 investigation:
# [investigator_llm]
# model = "qwen3:32b"
# timeout = 180
# max_tokens = 0
# max_steps = 6
# wall_clock_s = 300.0
```

Two practical notes for local Ollama/vLLM in Docker:
1. **Set a non-empty dummy key in `.env`:** `dokimasia/classify.py` (`api_key_from_env`) fails closed if `key_env` is unset or empty, even when a local Ollama server does not require authentication. Add `OLLAMA_API_KEY=ollama` to `.env`.
2. **Linux `host.docker.internal`:** On Docker Desktop (macOS/Windows), `host.docker.internal` resolves automatically. On native Linux Docker Engine, either run Ollama on a shared Docker network or add `extra_hosts: ["host.docker.internal:host-gateway"]` in a local `compose.override.yaml` (and ensure Ollama listens on the bridge IP rather than only `127.0.0.1`).

---

## 5. Tips, Tricks & Common Pitfalls

### 1. Keep Phase 1 (`[llm]`) fast and non-reasoning
Phase 1 runs on every incoming email before flags/quarantine are applied. Putting a heavy thinking/reasoning model in `[llm]` causes two immediate problems:
- **Latency spikes:** 10–30+ seconds per email instead of `< 2s`, stalling inbox polling bursts.
- **Hidden-token cost blowup:** Reasoning models can spend 3,000–20,000 hidden thinking tokens classifying a harmless newsletter — 10–20× more output tokens than a fast flash model.

If you use a hybrid reasoning model in `[llm]`, set `reasoning_effort = "none"` or `"minimal"` (when supported by the provider) and keep deep reasoning strictly inside `[investigator_llm]`.

### 2. Avoid the `max_tokens` truncation trap on reasoning models
Many reasoning models count **hidden chain-of-thought tokens** against `max_tokens`. With a fixed cap like `max_tokens = 2000`, the model can exhaust its entire budget thinking and return an empty JSON body with `finish_reason = "length"`.

Dokimasia automatically retries uncapped once if a call hits `finish_reason = "length"`, **but** setting `max_tokens = 0` directly in `[investigator_llm]` avoids wasted retry calls and latency from the start:
```toml
[investigator_llm]
max_tokens = 0
temperature = "omit"
reasoning_effort = "medium"   # or "high"
```
Valid `reasoning_effort` values accepted by [`dokimasia/config.py`](../dokimasia/config.py) are `""`, `"none"`, `"minimal"`, `"low"`, `"medium"`, `"high"`, `"xhigh"`, and `"max"`. Avoid `"xhigh"` / `"max"` unless you also increase `timeout` and `wall_clock_s`, as a single step can otherwise outlive your HTTP timeout.

### 3. Field-by-field inheritance between `[llm]` and `[investigator_llm]`
`effective_investigator_llm()` merges `[investigator_llm]` over `[llm]` field-by-field:
- Omitted fields (`base_url`, `key_env`, `timeout`, `max_tokens`, etc.) fall back to `[llm]`.
- Explicit `max_tokens = 0` overrides a positive `[llm].max_tokens`.
- Explicit `temperature = "omit"` omits `temperature` from Phase-2 requests even when `[llm]` keeps `temperature = 0.0`.
- Both the **Async Investigator** (`dokimasia/investigator.py`) and **Phase-2 stateless second opinion** (`dokimasia/classify.py:second_opinion`) use `[investigator_llm]`.

### 4. Take advantage of prompt caching
Phase 1 sends the exact same ~1,000-token `SYSTEM` prompt on every email, and multi-step Investigator loops re-read earlier tool outputs on each step. Choosing a provider/route that supports automatic prefix caching (OpenAI, DeepSeek/DeepInfra routes with caching, Anthropic, OpenRouter with sticky provider routing, or local vLLM/SGLang prefix caching) significantly reduces input token costs.

### 5. Check multilingual accuracy (`en` / `nl` / `de`) and local model sizing
- Dokimasia localizes prompts and `reasons` to `[instance].language` (`en`, `nl`, or `de`).
- Very small local models (`<= 4B` parameters) frequently struggle with strict nested JSON (`asks_for` booleans + `bill` extraction), drift back into English reasons on Dutch/German mail, or over-flag benign first-contact correspondence.
- For local deployments, **8B–14B (Q4_K_M or higher)** is a practical minimum for `[llm]`, and **24B–32B+** (or a cloud `[investigator_llm]`) is recommended if you rely heavily on the multi-step Investigator.
- Always validate a new model for 24–48 hours in `mode = "dark"` and inspect **Portal → Statistics** and **Portal → Investigated** for timeouts, parse errors, or unexpected `review` volume before switching to `flag_only` or `move`.

### 6. Why not decision-only ("System One") models like Clef or Jev?
Prefill-only decision models (e.g. Cloudflare Clef / Clef 2 / Clef-flash, TypeSafe Jev) return calibrated probabilities over closed-set options with `$0` output tokens, **but** they use a separate non-OpenAI Decisions API (`/v1/systemone`) and cannot emit free-text fields. Because Dokimasia's Phase 1 also extracts `reasons`, `claimed_org`, and structured `bill` fields (`payee`, `amount`, `iban`, `due_date`, `invoice_no`) — and Phase 2 requires multi-step tool reasoning — standard OpenAI-compatible Chat Completions models remain simpler, more portable, and already very inexpensive at personal/family/small-team volumes.

---

## 6. Optional Lanes: Embeddings & Relation v2 Labeling

### Semantic Tactic Memory & Public Scam Playbooks (`BAAI/bge-m3`)
To enable `pgvector` semantic tactic recall (`[features].tactic_memory = true`) and seed public scam playbooks (`scripts/seed_tactic_memory.py`), set an embedding key in `.env`:

```env
# Used by dokimasia/tactic_memory.py and dokimasia/relation_live.py
# (falls back to DEEPINFRA_API_KEY if DOKIMASIA_RELATION_LIVE_KEY is unset)
DOKIMASIA_RELATION_LIVE_KEY=replace-with-deepinfra-api-key
```

Dokimasia calls DeepInfra's OpenAI-compatible embeddings endpoint with `BAAI/bge-m3` (1024 dimensions), skips bulk/own-domain/routine mail via `tactic_memory.should_lookup()`, and enforces a 1.5s fail-open wall-clock cap so an embedding outage never delays inbox delivery.

### Relation v2 Batch Intent Labeling (Optional `ops` Worker)
Most historical and live headers are labeled locally for free by deterministic packs (`dokimasia/taxonomy.py`). Only unmatched headers enter the optional batch label lane when `DOKIMASIA_RELATION_LABEL_BASE` and `DOKIMASIA_RELATION_LABEL_KEY` are explicitly configured in `.env`:

```env
# Optional: activate Relation v2 batch intent labeling in ops
DOKIMASIA_RELATION_LABEL_BASE=https://ollama.com/v1
DOKIMASIA_RELATION_LABEL_KEY=replace-with-api-key

# Optional tuning (defaults shown)
DOKIMASIA_RELATION_LABEL_MODEL=deepseek-v4-flash
DOKIMASIA_RELATION_LABEL_MAX_TOKENS=0
DOKIMASIA_RELATION_LABEL_TIMEOUT=120
DOKIMASIA_RELATION_LABEL_TEMPERATURE=0.0          # or "omit" for reasoning models
DOKIMASIA_RELATION_LABEL_REASONING_EFFORT=        # "" | none | minimal | low | medium | high | xhigh | max
DOKIMASIA_RELATION_LABEL_LIMIT_HOUR=4             # up to 16 messages per call
DOKIMASIA_RELATION_LABEL_LIMIT_DAY=48
```

---

## 7. Rough Monthly Cost Expectations

Assuming ~2,000 input + ~180 output tokens per Phase-1 email, ~10% of mail entering Phase 2 (~4 tool steps average), and a fast flash Phase-1 model (~$0.15–$0.30/M in, ~$0.60–$1.20/M out) paired with a mid-tier/frontier Phase-2 reasoning model:

| Mail volume (per mailbox) | Emails / month | Phase 1 (`[llm]`, fast flash) | Phase 2 (`[investigator_llm]`, ~10% slice) | Typical total |
|---|---:|---:|---:|---:|
| Light personal (~30/day) | ~900 | ~$0.40 – $0.80 | ~$0.30 – $1.50 | **~$1 – $2 / month** |
| Active personal (~100/day) | ~3,000 | ~$1.20 – $2.50 | ~$1.00 – $5.00 | **~$2 – $8 / month** |
| Heavy / small-team (~300/day) | ~9,000 | ~$3.50 – $7.50 | ~$3.00 – $15.00 | **~$7 – $23 / month** |
| Local Ollama / vLLM | Any | $0 API cost | $0 API cost | **Hardware / electricity only** |

*Actual spend varies with email length (`max_body_chars`), provider prefix-cache hit rate, reasoning effort in `[investigator_llm]`, and how often you enable optional web/tactic enrichment.*

---

## Troubleshooting

- **Phase-1 or Phase-2 fails with `output truncated at max_tokens=...`:** You are running a reasoning model with a fixed `max_tokens` cap. Set `max_tokens = 0` in `[investigator_llm]` (or `[llm]`), or switch `[llm]` to a non-reasoning flash model.
- **HTTP `400` mentioning unsupported `temperature`:** Some reasoning endpoints reject `temperature = 0.0`. Set `temperature = "omit"` in `[investigator_llm]` (or `[llm]`).
- **Local Ollama fails with `OLLAMA_API_KEY not found in environment`:** Set `OLLAMA_API_KEY=ollama` (any non-empty string) in `.env` so Dokimasia's fail-closed key loader succeeds.
- **High Phase-1 latency (> 5–10s per email):** Check whether `[llm]` is pointing at a reasoning model or an overloaded free tier; move the reasoning model to `[investigator_llm]` and use a dedicated fast chat model in `[llm]`.
- **Investigator jobs frequently hit `timeout` or `wall_clock_s`:** Lower `reasoning_effort` from `"high"`/`"max"` to `"medium"`, or raise `[investigator_llm].timeout` (e.g. `180`) and `wall_clock_s` (e.g. `300.0`).
