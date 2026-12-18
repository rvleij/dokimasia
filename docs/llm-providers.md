# LLM Models & Provider Guide

Dokimasia works with any **OpenAI-compatible Chat Completions API** (`/v1/chat/completions` supporting JSON output) — cloud-hosted or 100% local. Because deterministic security rules, behavioral baselines, and authenticated self-mail skips already filter routine mail at zero token cost, matching the **right model class to each workload** keeps triage fast and affordable.

This guide covers:
- Splitting workloads between **Fast Intake Triage (`[llm]`)** and **Deep Investigation (`[investigator_llm]`)**
- Recommended setups (budget two-tier cloud, simple single-model cloud, 100% local zero-egress)
- Provider comparison and copy-paste TOML snippets
- Practical tuning tips, reasoning-model pitfalls, and monthly cost estimates
- Optional semantic embeddings and batch intent labeling

---

## 1. Two-Tier Model Architecture

Every mailbox configuration (`config/mailboxes/<label>.toml`) supports an optional two-tier split:

| Workload | Config section / env | Traffic share | What matters most | Ideal model class |
|---|---|---|---|---|
| **Fast Intake Triage** | `[llm]` | ~100% of non-skipped mail | Low latency (`< 2s`), strict JSON fields (verdict, category, asks, claimed org, invoice fields, localized reasons), reliable `en`/`nl`/`de` comprehension | **Fast, low-cost non-reasoning chat model** (or thinking disabled/minimal) |
| **Deep Investigation & Second Opinion** | `[investigator_llm]` *(unset fields inherit from `[llm]`)* | ~5–15% (uncertain / behavioral-pivot slice) | Multi-step planning (up to 8–10 read-only steps across 9 tools), prompt-injection resilience, nuanced BEC/VEC judgment, clear localized summaries | **Strong reasoning or frontier general model** |
| **Semantic Tactic Memory & Shape Embeddings** *(optional)* | `DOKIMASIA_RELATION_LIVE_KEY` / `DEEPINFRA_API_KEY` | Cold, flagged, or drifting mail (skips routine mail) | Dense 1024-d multilingual vectors (`BAAI/bge-m3`) for `pgvector` similarity within a 1.5s fail-open budget | **Dedicated embedding model (`BAAI/bge-m3`)** |
| **Batch Intent Labeling** *(optional, `ops`)* | `DOKIMASIA_RELATION_LABEL_*` | Only headers unmatched by local rule packs (capped at 4/hr, 48/day) | Batched 15-intent header classification (up to 16 headers per call) with strict JSON | **Fast, low-cost JSON model** (default: `deepseek-v4-flash`) |

> **Why Dokimasia is naturally token-efficient:**
> 1. `[skip_review].addresses` (strictly gated on authenticated `smtp.auth=`) skips trusted internal/monitoring alerts before any AI call.
> 2. Local deterministic rules, brand/tactic/intent packs, and behavioral checks run at zero token cost and enforce `final = max(model_verdict, rule_floor)`.
> 3. Prompt inputs are tightly bounded (`max_body_chars = 6000`, `max_links = 25`, OCR snippets capped at 2,000 chars, compact baseline summaries).
> 4. When an inline second opinion cleanly resolves a soft initial warning, Dokimasia avoids queueing a redundant background Investigator run.

---

## 2. Recommended Setups at a Glance

| Profile | `[llm]` (Fast Intake — 100% of mail) | `[investigator_llm]` (Deep Investigation — ~5–15%) | Best for |
|---|---|---|---|
| **Two-tier cloud (Recommended)** | Fast, inexpensive non-reasoning or low-effort model (e.g. `deepseek-v4.1-flash`, `gpt-4o-mini`, Gemini Flash / Flash-Lite, Claude Haiku via OpenRouter) | Frontier reasoning model from a **distinct model family** (`reasoning_effort = "medium"` or `"high"`, `max_tokens = 0`, `temperature = "omit"`) | Best balance of `< 2s` inbox speed, low cost, cross-family diversity, and deep BEC/VEC accuracy |
| **Simple single-model cloud** | One strong fast model (e.g. `deepseek-v4.1-flash` or `gpt-4o-mini`) | *(Omit `[investigator_llm]` — investigation inherits `[llm]`)* | Quickest 5-minute start; easy to add a dedicated `[investigator_llm]` later |
| **100% local / zero egress** | Local Ollama / vLLM 8B–14B instruct model (e.g. Qwen 2.5/3 14B, Llama 3.1/3.3 8B+ Q4/Q8) | Local 24B–32B+ instruct/reasoning model (or omit to share `[llm]`) | Full data privacy — email text never leaves your LAN |
| **Single gateway key** | Any fast flash model on OpenRouter or self-hosted LiteLLM | Any frontier reasoning model from a distinct family on OpenRouter or LiteLLM | One API key (`OPENROUTER_API_KEY` or `LITELLM_API_KEY`) for both tiers |

> **Tip — use distinct model families across tiers:** Pairing a fast model from one family in `[llm]` with a cautious reasoning model from a **different** family in `[investigator_llm]` avoids correlated blind spots on prompt injections, brand impersonation, and Dutch/German phrasing.

---

## 3. Provider Comparison

| Provider | OpenAI-compatible `base_url` | Typical `key_env` | Prompt caching | Privacy / egress notes | Good fit for |
|---|---|---|---|---|---|
| **Ollama Cloud** | `https://ollama.com/v1` | `OLLAMA_API_KEY` | Provider-dependent | Cloud API; review current provider data-retention terms | Fast open-weight models (`deepseek-v4.1-flash`, Qwen, GLM) with simple setup |
| **OpenAI** | `https://api.openai.com/v1` | `OPENAI_API_KEY` | Automatic prefix caching | API inputs are not trained on by default; ZDR available on eligible plans | Reliable JSON mode, multilingual coverage, reasoning models for deep investigation |
| **OpenRouter** | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Passed through on supported routes | Supports ZDR / provider-allowlist routing in dashboard | Pairing a cheap triage model with a frontier Investigator under one API key |
| **DeepInfra** | `https://api.deepinfra.com/v1/openai` | `DEEPINFRA_API_KEY` | Model/route dependent | Cloud open-weight inference; also hosts `BAAI/bge-m3` embeddings | Low-cost open-weight models plus optional tactic-memory embeddings |
| **Local Ollama / vLLM** | `http://host.docker.internal:11434/v1` *(or LAN/container URL)* | `OLLAMA_API_KEY` *(set any non-empty placeholder in `.env`)* | Local KV-cache reuse (vLLM/SGLang prefix caching) | **Zero third-party egress** (pair with local SearXNG if using web verify) | Homelabs with an NVIDIA/AMD GPU or Apple Silicon host |
| **LiteLLM Proxy** | `http://litellm:4000/v1` | `LITELLM_API_KEY` | Depends on upstream | Centralizes keys, spend caps, and aliases across mailboxes | Multi-mailbox / family / small-team setups |

> **Privacy reminder:** Dokimasia sends bounded metadata, links, and up to `max_body_chars` (default `6000`) of body text to `[llm]` and `[investigator_llm]` — never raw attachments or unrelated mailboxes. Review your provider's Zero Data Retention (ZDR) terms, or point both sections at local Ollama/vLLM for zero external traffic.

---

## 4. Copy-Paste Configuration Examples

Place these inside `config/mailboxes/primary.toml` (**never** put raw API keys in TOML — set `key_env` to the environment variable name and store the actual secret in `.env`).

### Example A — Recommended Two-Tier Cloud Split (Ollama Cloud / OpenRouter / Mixed Providers)

Use a fast, affordable chat model for every email (`[llm]`) and reserve a stronger reasoning model for the ~5–15% uncertain slice (`[investigator_llm]`):

```toml
[llm]
base_url = "https://ollama.com/v1"
model = "deepseek-v4.1-flash"
key_env = "OLLAMA_API_KEY"
timeout = 45
max_body_chars = 6000
max_tokens = 0                         # 0 = safe if `low` emits thinking tokens (or use 2000 with "none")
reasoning_effort = "low"               # explicit "none" or "low": hybrid models like deepseek-v4.1-flash-1214 default to high thinking if omitted
temperature = 0.0

[investigator_llm]
# Inherits base_url / key_env from [llm] unless overridden here.
# Prefer a distinct, low-hallucination reasoning family from [llm] (can also point at OpenRouter/another provider).
model = "glm-5.4"                      # or e.g. "openai/gpt-6.1-sol" via OpenRouter
timeout = 180
max_tokens = 0                         # 0 = omit cap so hidden thinking tokens never truncate JSON
reasoning_effort = "high"              # "low" | "medium" | "high"
temperature = "omit"                   # omits temperature for reasoning endpoints that reject it
max_steps = 8                          # configurable up to 10
wall_clock_s = 300.0                   # job leases & stale timers automatically scale above this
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

# Optional larger local model for deep background investigation:
# [investigator_llm]
# model = "qwen3:32b"
# timeout = 180
# max_tokens = 0
# max_steps = 6
# wall_clock_s = 300.0
```

Two practical notes for local Ollama/vLLM in Docker:
1. **Set a non-empty dummy key in `.env`:** Dokimasia's credential loader fails closed if `key_env` is unset or empty, even when local Ollama does not enforce auth. Add `OLLAMA_API_KEY=ollama` to `.env`.
2. **Linux `host.docker.internal`:** On Docker Desktop (macOS/Windows), `host.docker.internal` works automatically. On Linux Docker Engine, either attach Ollama to the same Docker network or add `extra_hosts: ["host.docker.internal:host-gateway"]` in a local `compose.override.yaml` (and bind Ollama to the bridge IP rather than only `127.0.0.1`).

---

## 5. Tips, Tricks & Common Pitfalls

### 1. Keep Fast Intake (`[llm]`) non-reasoning (and set `reasoning_effort` explicitly on hybrid models)
Fast intake runs synchronously on every incoming email before mailbox flags or quarantine are applied. Putting a slow thinking model in `[llm]` causes two problems:
- **Latency spikes:** 10–30+ seconds per email instead of `< 2s`, stalling inbox bursts.
- **Hidden-token cost blowup:** Thinking models can spend 3,000–20,000 hidden reasoning tokens evaluating a routine newsletter — 10–20× more output tokens than a fast flash model.

**Watch out for default-on hybrid models:** Some newer flash models (such as `deepseek-v4.1-flash-1214`) enable `high` thinking **by default** when `reasoning_effort` is omitted. Always set `reasoning_effort = "none"` or `"low"` explicitly in `[llm]` for hybrid models (and keep `max_tokens = 0` when using `"low"` so brief thinking traces cannot truncate JSON), reserving heavy thinking for `[investigator_llm]`.

### 2. Avoid the `max_tokens` truncation trap and `"max"` effort quirks on reasoning models
Many reasoning endpoints count **hidden chain-of-thought tokens** toward `max_tokens`. With a cap like `max_tokens = 2000`, a model can run out of budget mid-thought and return truncated or empty JSON (`finish_reason = "length"`).

Dokimasia automatically retries uncapped once on `finish_reason = "length"`, **but** setting `max_tokens = 0` upfront in `[investigator_llm]` eliminates wasted retries:
```toml
[investigator_llm]
max_tokens = 0
temperature = "omit"
reasoning_effort = "medium"   # or "high"
```
Accepted `reasoning_effort` values are `""`, `"none"`, `"minimal"`, `"low"`, `"medium"`, `"high"`, `"xhigh"`, and `"max"`. **Be cautious with `"xhigh"` / `"max"`:**
- **Not uniformly supported across proxies/providers:** For example, some Ollama endpoints reject top-level `"max"` on Chat Completions while direct DeepSeek and OpenRouter routes accept it. Verify your endpoint accepts `"max"` before enabling it.
- **Verbosity and timeout risk:** Maximum-effort models can emit extremely long chain-of-thought traces on every tool-call turn, exhausting `timeout` or `wall_clock_s` (`300s`) across multi-step investigations and slowing synchronous second-opinion calls. Start at `"medium"` or `"high"` and only step up if needed alongside higher `timeout` and `wall_clock_s`.

### 3. Favor cross-family diversity & low hallucination over coding-agent benchmarks
When choosing `[investigator_llm]`, headline coding or terminal-agent scores can be misleading for email security:
- **Use a different model family than `[llm]`:** `[investigator_llm]` powers both the synchronous `second_opinion` check and the multi-step background Investigator. Using the same model family on both tiers creates correlated blind spots (similar failures on prompt-injection framing, brand impersonation, or Dutch/German idioms). Pairing e.g. DeepSeek Flash in `[llm]` with GLM, OpenAI, Anthropic, or Gemini in `[investigator_llm]` gives genuine second-opinion diversity.
- **Calibration / non-hallucination matters more than raw benchmark rank:** Dokimasia's investigator is explicitly allowed to return `verdict: "safe"` on soft Phase-1 floors (`phase1_hard: false`) and writes summaries shown directly to humans in the portal. Models calibrated to abstain/verify carefully (low hallucination rate) are much safer than aggressive guessers even when aggregate intelligence scores look nearly identical.
- **Sequential single-JSON loop caveat:** Dokimasia's investigator runs a strict sequential one-JSON-object-per-turn loop (`response_format = {"type": "json_object"}`) rather than native parallel tool calling. Model updates whose main improvement (or price bump) comes from native parallel tool calling or long-horizon computer-use agents will not speed up Dokimasia's investigator turns.
- **Consider LiteLLM cross-provider failover for multi-mailbox reliability:** When running multiple mailboxes or a family/small-team instance, putting a LiteLLM proxy in front of `[llm]` lets you back a fast open-weight alias (like `deepseek-v4-flash`) with an automatic fallback provider (e.g., Ollama Cloud primary → DeepInfra fallback) without changing mailbox TOMLs.

### 4. Field-by-field inheritance between `[llm]` and `[investigator_llm]`
`[investigator_llm]` inherits unset fields directly from `[llm]`:
- Omitted settings (`base_url`, `key_env`, `timeout`, etc.) fall back to `[llm]`.
- Explicit `max_tokens = 0` overrides a positive cap set in `[llm]`.
- Explicit `temperature = "omit"` omits `temperature` on deep-investigation and second-opinion calls even when `[llm]` keeps `temperature = 0.0`.
- Both the background Investigator and stateless AI second-opinion checks use `[investigator_llm]`.

### 5. Take advantage of prompt caching
Fast triage sends the same system prompt on every email, and multi-step investigations resend prior context on each step. Providers supporting automatic prefix caching (OpenAI, DeepSeek/DeepInfra cached routes, Anthropic, OpenRouter sticky routes, or local vLLM/SGLang prefix caching) significantly reduce input token spend.

### 6. Check multilingual accuracy (`en` / `nl` / `de`) and local model sizing
- Dokimasia localizes prompts and warning explanations to `[instance].language` (`en`, `nl`, or `de`).
- Very small local models (`<= 4B` parameters) often struggle with nested JSON schemas, drift back into English explanations on Dutch/German mail, or over-flag harmless first-time emails.
- For local hosting, **8B–14B (Q4_K_M or higher)** is a realistic floor for `[llm]`, and **24B–32B+** (or a cloud `[investigator_llm]`) helps when relying on multi-step investigations.
- Run a new model in `mode = "dark"` for 24–48 hours and check **Portal → Statistics** and **Portal → Investigations** for parse errors, timeouts, or noisy flags before enabling `flag_only` or `move`.

### 7. Why not classification-only ("System One") models?
Single-logit classifiers cannot output structured explanations, claimed organization names, or parsed invoice fields (`payee`, `amount`, `iban`, `due_date`, `invoice_no`), nor can they drive multi-step tool calls during investigation. Standard Chat Completions models keep setup uniform and remain inexpensive at personal and small-team volumes.

---

## 6. Optional Lanes: Semantic Memory & Batch Intent Labeling

### Semantic Tactic Memory & Public Scam Playbooks (`BAAI/bge-m3`)
To enable semantic scam-pattern matching (`[features].tactic_memory = true`) and load curated public playbooks (`scripts/seed_tactic_memory.py`), configure an embedding API key in `.env`:

```env
# Falls back to DEEPINFRA_API_KEY if DOKIMASIA_RELATION_LIVE_KEY is unset
DOKIMASIA_RELATION_LIVE_KEY=replace-with-deepinfra-api-key
```

Dokimasia uses `BAAI/bge-m3` (1024 dimensions), skips routine/bulk mail automatically, and enforces a 1.5-second fail-open timeout so embedding outages never stall mail delivery.

### Batch Intent Labeling (Optional `ops` Worker)
Most incoming and historical headers are categorized locally for free by built-in intent rules. Only unmatched headers use the optional batch labeling lane when `DOKIMASIA_RELATION_LABEL_BASE` and `DOKIMASIA_RELATION_LABEL_KEY` are set in `.env`:

```env
# Optional: enable batch intent labeling in ops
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

Assuming ~2,000 input + ~180 output tokens per arriving email, ~10% reaching deep investigation (~4 tool steps on average), and a fast flash triage model (~$0.15–$0.30/M in, ~$0.60–$1.20/M out) paired with a mid-tier/frontier reasoning model:

| Mail volume (per mailbox) | Emails / month | Fast Intake (`[llm]`) | Deep Investigation (`[investigator_llm]`, ~10%) | Typical total |
|---|---:|---:|---:|---:|
| Light personal (~30/day) | ~900 | ~$0.40 – $0.80 | ~$0.30 – $1.50 | **~$1 – $2 / month** |
| Active personal (~100/day) | ~3,000 | ~$1.20 – $2.50 | ~$1.00 – $5.00 | **~$2 – $8 / month** |
| Heavy / small-team (~300/day) | ~9,000 | ~$3.50 – $7.50 | ~$3.00 – $15.00 | **~$7 – $23 / month** |
| Local Ollama / vLLM | Any | $0 API cost | $0 API cost | **Hardware / electricity only** |

*Actual cost depends on `max_body_chars`, prompt-cache hit rates, `reasoning_effort`, and optional enrichment settings.*

---

## Response validation

Cloud and local OpenAI-compatible endpoints use the same [reply checks](../dokimasia/classify.py). You can keep your current models, endpoints and keys. The reader accepts up to 2 MiB per chat response and 262,144 characters of answer text. Setting `max_tokens = 0` omits the provider token cap while retaining these limits.

For primary classification, return one JSON object with a recognized `verdict` and finite `confidence` from 0 to 1. Use JSON booleans for request flags. A Markdown fence, leading `<think>` block, or brief non-JSON wrapper around one unambiguous object is accepted. Duplicate keys, multiple JSON objects, non-finite numbers and incorrectly typed fields invalidate the answer. Keep explanations inside the response fields.

**Model response invalid** in the portal means the worker used a review recommendation with zero confidence, preserving independent rule and payment evidence while allowing deferred investigation to escalate (never auto-lower). Malformed primary answer text retries at most once; invalid provider envelopes fail immediately. Token truncation and transient transport failures retain their separate retry handling. If this label recurs, verify the endpoint's JSON mode and response format with a synthetic message before changing token budgets.

## Troubleshooting

- **Triage or investigation fails with `output truncated at max_tokens=...`:** A thinking model hit its token cap before emitting JSON. Set `max_tokens = 0` in `[investigator_llm]` (or `[llm]`), or switch `[llm]` to a non-reasoning model.
- **HTTP `400` mentioning unsupported `temperature`:** Some reasoning models reject `temperature = 0.0`. Set `temperature = "omit"`.
- **Local Ollama fails with `OLLAMA_API_KEY not found in environment`:** Add `OLLAMA_API_KEY=ollama` (any non-empty value) to `.env`.
- **High initial triage latency (`> 5–10s` per email):** Ensure `[llm]` uses a fast non-reasoning model and move slower thinking models into `[investigator_llm]`.
- **Background investigations hit `timeout` or `wall_clock_s`:** Lower `reasoning_effort` from `"high"`/`"max"` to `"medium"`, or raise `[investigator_llm].timeout` and `wall_clock_s`.
