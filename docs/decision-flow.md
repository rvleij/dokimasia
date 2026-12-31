# Dokimasia Mail Processing Decision Flow

This document maps the exact end-to-end decision flow implemented across Stage 1 intake, the Doubt Gate, universal `hold_phase1` alert holding, the unified durable IMAP action outbox (`profile_action_outbox`), Stage 2 Investigator contract verification, the IBAN trust lifecycle, and Portal human decisions.

For runtime container topology see [`docs/architecture.md`](architecture.md). For agent harness guardrails see [`docs/target-architecture-agent-harness.md`](target-architecture-agent-harness.md). For reading recorded timelines see [`docs/case-diagnostics.md`](case-diagnostics.md). For portal button effects see [`docs/flag-answers.md`](flag-answers.md).

---

## 1. End-to-End Mail Processing Pipeline

```mermaid
flowchart TD
    IMAP["IMAP INBOX (read-only EXAMINE + BODY.PEEK)"] --> Fetch["Stage 1 Intake: Fetch, Parse, Dedupe, Self-Mail Bypass"]
    Fetch -->|"Duplicate or authenticated skip_review"| DoneSkip["Log duplicate or bypass (no model call)"]
    Fetch -->|"Process"| Stage1["Stage 1 Analysis (rules, attachment sandbox, baselines, fast LLM, live review_feedback, contact evidence)"]
    Stage1 --> Gate{"evaluate_doubt_gate"}

    Gate -->|"No gate matched and level == 0"| CleanDone["Level 0 Clean (optional Checked marker, commit learning)"]
    Gate -->|"Gate matched and hold_alert == True"| HoldPath["hold_phase1 (all mailboxes): Suppress Stage-1 flag & push; queue Stage 2 job (hold_alert=true)"]
    Gate -->|"Gate matched and hold_alert == False (high risk / changed IBAN / flood / learned spam)"| ImmPath["profile_actions.intake: Create Decision Card + alert + durable profile_action_outbox; queue Stage 2"]

    ImmPath --> Outbox1["Unified Durable Outbox: Tier A (CONDSTORE+UIDPLUS) or Tier B (Gmail/generic) flag or unread AI Quarantine move"]
    HoldPath --> Stage2["Stage 2 Background Investigator (read-only tool belt + verify_evidence_contract)"]
    ImmPath --> Stage2

    Stage2 --> Outbox2["Queue investigator_outbox row"]
    Outbox2 --> Drain{"Single-writer Drain Order: profile_actions -> investigator_worker -> profile_actions"}
    Drain -->|"soft_clear, iban_verified_clear, or iban_observed_clear"| ClearPath["Supersede pending Stage-1 outbox or remove Dokimasia-owned flag; optional Checked; expire open Decision Card unless warning_unchanged"]
    Drain -->|"upgrade (conf >= 0.75)"| UpPath["Upgrade owned flag or unread AI Quarantine move + unified Decision Card & alert"]
    Drain -->|"keep_human or fallback_alert"| HumanPath["Emit/keep warning + open Decision Card"]

    HumanPath --> Portal["Portal Human Decision (review_valid / review_valid_anchor / review_spam + Undo / review_self)"]
    Portal --> CardIntent["Durable Outbox & Card Intent worker: unflag_restore or spam_to_junk (dynamic Spam/Junk) + closed-loop learning"]
```

### Key runtime switches affecting flow

| Switch | Where checked | Effect |
| --- | --- | --- |
| `[actions].mode` | Mailbox TOML (`dark` / `card_only` / `flag_only` / `move`) | Steady-state write mode for every mailbox. Every non-dark PostgreSQL mailbox routes flags, unread quarantine moves (including unbound malformed-header quarantine + durable RLS-protected quarantine mark queue `032`), and manual spam moves through the unified durable outbox (`profile_action_outbox`). |
| Write pause overlay (`card_only`) | `profile_action_policy` / Portal Pause-Resume | Safety circuit-breaker (tripped automatically on `uncertain` IMAP receipts or INBOX `UIDVALIDITY` resets, or toggled manually by the mailbox owner/operator in the Portal). Pauses automatic IMAP writes while keeping read-only intake, cards, and alerts active. |
| `hold_phase1` | `main._process_uid` | Active for **all** mailboxes whenever Investigator is enqueueable, `inv_gate["hold_alert"]` is true, and there is no changed IBAN, buried flood alert, or learned spam. Suppresses Stage-1 flags and push notifications until Stage 2 finishes, eliminating cleared-mail false-flag races. |
| `[actions].allow_manual_spam_move` | Mailbox TOML (default `true`) | Enables the Portal *"This is spam"* move to the resolved `[folders].spam` folder (`\Junk` / `Junk` / `Spam` / `[Gmail]/Spam`) with *Undo* (`restore_inbox`). |
| `[actions].monitor_folder_moves` | Mailbox TOML (default `true`) | Default-on background folder-move monitor (`profile_behavior`) for all non-dark mailboxes. Watches `Junk`/`Spam`, `Archive`, and Portal-approved **Context + Learning** custom folders (`034`) via read-only `BODY.PEEK` to update relation baselines (`contact.in_junk`, authenticated non-hard `contact.in_n` via owned synthetic copies) and tactic/calibration learning, while running hybrid discovery for optional Portal consent. |
| `[folders].context_extra` / `context_exclude` | Mailbox TOML + Portal `/leren` | Up to 5 custom IMAP folders merged from TOML and Portal approvals for read-only Stage-2 history and digest-verified refetch (opaque folder roles in prompts; `Trash`/`Junk`/`Drafts` always excluded; Portal Exclude vetoes duplicate TOML extras). |
| `mark_checked` | `cfg.actions.mark_checked` | Stamps `Dokimasia-Checked` on final clean mail (skipped in `dark` / `card_only` or when writes are paused). Even when `false`, Stage-2 clears remove Dokimasia-owned `level >= 1` warnings and expire the open Decision Card. |
| `[mailbox_profile].newsletter_payment_reassessment` | Mailbox TOML (`enabled` / `shadow` / `disabled`, default `enabled`) | Allows narrow Round-2 reassessment of promotional newsletters misclassified by Stage 1 as payment requests when deterministic checks confirm clean sender/brand links and zero IBANs, invoices, attachments (`has_any_attachment`, ignoring inline CID logos), or payment-portal demands. Cleared disputed asks (`disputed_asks_cleared`) are filtered from deferred learning. |
| `[investigator_llm].concurrency` | Mailbox TOML (`1..4`, default `1`) | Read-only Stage-2 worker threads per mailbox (prioritizing human-requested and live mail ahead of catch-up; catch-up yields at `max(8, concurrency * 4)` pending jobs). All IMAP mutations remain single-writer through `investigator_outbox`. |

---

## 2. Stage 1 Intake, Attachment Coverage, Floors & Doubt Gate

```mermaid
flowchart TD
    Start["Raw message <= 64 MiB"] --> Parse["Bounded MIME parse + edge Authentication-Results (spf, dkim, dmarc, dkim_aligned, dkim_fails, selector shape, local_submission)"]
    Parse --> Dedupe{"Duplicate delivery or authenticated bypass?"}
    Dedupe -->|"Yes"| ExitSkip["Skip classification"]
    Dedupe -->|"No"| Gather["Correspondent + Thread + Relation Baseline + Body IBANs + Offline Attachment/OCR Sandbox"]

    Gather --> AttCov["Attachment Coverage Classifier (attachment_channel)"]
    AttCov -->|"ok or unsupported in benign bucket (signature, image, audio_video, text, other)"| AttClean["Non-blocking for payment/lowering checks"]
    AttCov -->|"unsupported in blocking bucket (archive, office, message, risky) or missing mime_bucket or error/timeout/limit/encrypted/disabled"| AttGap["Blocking coverage gap (payment_attachment_unreadable / incomplete)"]

    AttClean --> Rules["Deterministic rule_signals (incl. lowerable foreign_brand_dkim_fail, url_userinfo, url_ip_host, mixed_script_display + homoglyph folding, img-alt link_summary, dual-use local_part_role, cross_domain_reply_to, authenticated-only bulk-header suppression) + Cache-first/bounded RDAP+DNS Sender Posture + Volume + Public Intel + Drift + Flood"]
    AttGap --> Rules
    Rules --> FastLLM["Stage 1 Fast AI Triage ([llm], default 24,000-char body budget; >limit sets body_truncated_phase1) -> category, org fit, asks_for, bill, payment_kind, verdict, confidence"]
    FastLLM --> PostModel["Optional post_model recheck (provider collision, thread pivot, novel sensitive ask)"]
    PostModel --> Feedback["Review feedback match + benign shape relaxation"]

    Feedback --> Routine{"routine_established_payment?"}
    Routine -->|"Yes: bill, safe >= 0.85, auth OK (strict DKIM+DMARC or local; aligned DKIM + dmarc != fail only if verified anchor match), no blocking attachment gap, no hard/changed/uncertain/external link"| RoutineTag["Set routine_payment=True, suppress payment ask floor"]
    Routine -->|"No"| Contact["assess_contact + contact_decision: max(model_verdict, rule_floor)"]
    RoutineTag --> Contact

    Contact --> Escalate{"Changed IBAN, fresh hard evidence, or volume anomaly?"}
    Escalate -->|"Yes"| EscUp["Escalate level / immediate alert"]
    Escalate -->|"No"| LocalLow{"inline_review eligible (not held)?"}
    EscUp --> LocalLow
    LocalLow -->|"local_lowering proof"| Lowered["Lower safe soft floor -> level 0, recheck gate"]
    LocalLow -->|"No proof"| DoubtGate["evaluate_doubt_gate"]
    Lowered --> DoubtGate

    DoubtGate --> GateList["Checks: high_risk (level>=2 or hard) | phase1_review | body_truncated_phase1 / inspection_incomplete | low_confidence_safe | ask_non_mature (suppresses payment if routine_payment at level 0) | first_sensitive_ask / sparse_mature_ask | cold_attachment_open_limited | cross_domain_reply_to | thread pivots | style/infra/composite drift | mailbox_ask_surprise (suppresses payment-only if routine_payment at level 0) | buried_alert | saas_novelty | payment_anchor_changed | unanchored_or_changed_iban | identity_impersonation"]
```

### Attachment coverage buckets (`dokimasia/attachment_channel.py`)

| Status / `mime_bucket` | Examples | Blocks payment / lowering checks? | Reported in diagnostics `Errors and coverage gaps`? |
| --- | --- | --- | --- |
| `status == "ok"` | PDF, DOCX, XLSX, PPTX, PNG, JPEG, SVG, ICS parsed cleanly | No | No |
| `unsupported` + benign bucket (`signature`, `image`, `audio_video`, `text`, `other`) | `.p7s`, `.gif`, `.wav`, `.csv`, `.xml` | **No** | **No** (still counted in operation rows and `statistics()['unsupported']`) |
| `unsupported` + blocking bucket (`archive`, `office`, `message`, `risky`) | `.zip`, `.doc`, `.eml`, `.html`, `.js`, `.exe`, `.iso`, `.lnk` | **Yes** | **Yes** |
| `unsupported` + missing/unknown `mime_bucket` | Legacy payloads without bucket | **Yes (fail-closed)** | **Yes** |
| Non-`ok` operational status | `encrypted`, `timeout`, `ocr_timeout`, `limit`, `invalid`, `disabled`, `sandbox_failed`, `budget_exceeded` | **Yes** | **Yes** |

---

## 3. Stage 2 Investigator Contract & IBAN Lifecycle

```mermaid
flowchart TD
    Job["Claimed investigator_job (priority: human/live > catch-up; refetch raw message via read-only IMAP; verify delivery digest + snapshot)"] --> Prompt["Build blinded IndependentModelView (round_handoff): deterministic facts, neutralized clipped-link labels, pre-model observations & 48,000-char body WITHOUT Round-1 AI verdict/reasons; expose verify_sender_website_iban ONLY when auth.dmarc == pass"]
    Prompt --> Loop["Bounded multi-step LLM loop (up to max_steps / wall_clock_s, Step-N evidence nudge, 11 read-only tools incl. read_email_body_segment, pre-delivery PG baselines, Sent OR TO/CC search, 7-path canonical IBAN proof)"]
    Loop --> Val{"Valid independent verdict, asks_for & confidence?"}

    Val -->|"Error / malformed / timeout"| ErrKeep["keep_human (or fallback_alert if hold_alert=true)"]
    Val -->|"Higher risk and conf >= 0.75"| Upgrade["upgrade (level 1/2/3; quarantine move only if independently supported, incl. url_userinfo deceptive_link)"]
    Val -->|"verdict != safe or conf < 0.85"| LowKeep["keep_human (low_confidence)"]
    Val -->|"safe and conf >= 0.85"| HardGuards{"Hard Lowering Guards (Python retains authoritative Round-1 floors/vetoes)?"}

    HardGuards -->|"pivot_detected, unresolved_sensitive_ask, inspection_incomplete (unless body_truncated_phase1 achieved full contiguous [0, total_chars) coverage or payment_link_text_clipped/payment_links_clipped reconstructed <=500 links), elevated_phase1_level (non-model-only), hard_signal_floor, rdap_young, ct_young_with_ask, public_intel_match (exact URL / corroborated host / legacy; soft disposable or single-feed bare/multi-tenant host requires host- or sender-specific grounding), learned_spam_floor, payment_anchor_changed (incl. live PG revocation)"| GuardKeep["keep_human (non-overridable)"]
    HardGuards -->|"Clear"| Compound["Compute shared_compound_vetoes (dmarc_failed, dkim_failed_unaligned, reply_redirect_sensitive_ask, off_channel_sensitive_ask [clearable only on authenticated user-initiated Sent callback], external_payment_link, brand_mismatch_risk)"]

    Compound --> Identity{"impersonation or lookalike signal?"}
    Identity -->|"Yes and blockers present"| ImpKeep["keep_human (impersonation_guard_blocked)"]
    Identity -->|"No (or clean)"| IbanBranch{"iban_needs_verification?"}

    IbanBranch -->|"Yes (early-return branch)"| WebProof{"Valid website IBAN proof (dmarc=pass, HTTPS own domain, 7-path canonical order) and no blockers or opaque_click_wrapper blockers?"}
    WebProof -->|"Yes"| WebClear["iban_verified_clear (level 0) + website receipt"]
    WebProof -->|"No"| CtxCheck{"iban_context_ok? (iban_context_logical, strict DKIM+DMARC pass or local, no veto/opaque_click_wrapper/changed/revoked/truncated/blocking att, sole valid unquoted IBAN, positive corroboration, tool_grounded)"}
    CtxCheck -->|"Yes"| CtxClear["iban_observed_clear (level 0) + save observed anchor + observed receipt"]
    CtxCheck -->|"No"| IbanKeep["keep_human (unverified_or_changed_iban) — stops here; later routes marked *_unnecessary"]

    IbanBranch -->|"No (passive IBAN, no IBAN, or matches verified anchor)"| WrapCheck{"opaque_click_wrapper present? If so, corroborated (established sender/org, CNAME ESP + aged, same-SLD TLD + aged, or bulk single-tracker + aged) and no compound veto?"}
    WrapCheck -->|"No (unproven tracker)"| NoDetKeep["keep_human (explicit opaque_click_wrapper blocker)"]
    WrapCheck -->|"Yes (or absent)"| SentC1{"Contract 1: sent_solicitation_proof?"}
    SentC1 -->|"Yes"| SoftClear["soft_clear (level 0)"]
    SentC1 -->|"No"| OrgC2{"Contract 2: org_baseline_corroboration (DMARC pass, non-shared, in_n >= 3)?"}
    OrgC2 -->|"Yes"| SoftClear
    OrgC2 -->|"No"| AgedC2b{"Contract 2b: aged_domain (soft lookalike; non-shared/non-multi-tenant; RDAP not_found blocks CT-only, registered_no_age/unsupported_tld allows CT fallback; outages/truncated CT never bypass)?"}
    AgedC2b -->|"Yes"| SoftClear
    AgedC2b -->|"No"| ImpBlock{"impersonation / lookalike still active?"}
    ImpBlock -->|"Yes"| UnprovenKeep["keep_human (unproven domain/sender)"]
    ImpBlock -->|"No"| C3{"Contract 3: ai_lowering_allowed (payment_auth_satisfied accepts aligned DKIM + dmarc != fail ONLY on verified anchor match)?"}
    C3 -->|"Yes"| SoftClear
    C3 -->|"No"| C4{"Contract 4: grounded_ai_clear (no Tier-1/compound veto and non-empty tool_grounded)?"}
    C4 -->|"Yes"| SoftClear
    C4 -->|"No"| FinalKeep["keep_human (no_deterministic_lowering_contract)"]
```

### IBAN trust state lifecycle

| State | How entered | Auto-clears matching repeat invoice? | What happens if a *different* IBAN appears? |
| --- | --- | --- | --- |
| `unknown` | Never seen for `(mailbox, from_addr)` | Only via Stage-2 website proof (`dmarc=pass`) or `iban_context_ok` (strict `dkim=pass + dmarc=pass` or local + corroboration) | Treated as first-time unverified IBAN |
| `observed` | Stage-2 `iban_context_ok` on first-time valid unquoted IBAN | Yes (continuity only — never auto-promotes to `verified`); human can click **Verify as anchor** or **Revoke** | Hard `payment_anchor_changed` (cannot overwrite) |
| `verified` | Human clicks `review_valid_anchor` or **Verify as anchor** (or CLI bootstrap) | Yes in Stage 1 (`routine_established_payment`) and Stage 2 — accepts `dmarc=pass` **or** (`dkim=pass` + `dkim_aligned=True` + `dmarc != fail`) **or** local submission | Hard `payment_anchor_changed` (non-lowerable, no anchor option) |
| `revoked` | Human clicks **Revoke** on observed/verified receipt | **Never** — always blocked | **Never** — any second IBAN from that sender also stays blocked for human review |

---

## 4. Portal Decision Eligibility, Manual IBAN Anchoring & Closed-Loop Learning

```mermaid
flowchart TD
    OpenCard["Open Decision Card (kind=mail, status=open, advice_for IS NULL)"] --> AnchorView{"portal_payment_anchor_candidate (SQL 013)"}
    AnchorView -->|"Single valid body/attachment IBAN, hard=false, changed=false, uncertain=false, not already verified, AND auth passes manual matrix"| OfferAnchor["Offer review_valid_anchor + review_valid + review_spam + review_self"]
    AnchorView -->|"Fails any predicate"| NoAnchor["Offer review_valid + review_spam + review_self only"]

    OfferAnchor --> UserPick{"Human choice (POST with CSRF + review_basis)"}
    NoAnchor --> UserPick

    UserPick -->|"review_valid_anchor"| VerifyRPC["portal_verify_payment_anchor (SECURITY DEFINER + advisory lock): re-verify predicates, upsert trust_state='verified'"]
    VerifyRPC --> RestoreQueue["Queue unflag_restore Card Intent"]
    UserPick -->|"review_valid"| RestoreQueue
    RestoreQueue --> CardWorker["Card Intent worker: remove owned flag + closed-loop learning (style_snapshot if dmarc=pass; deferred thread_turn if dmarc != fail)"]

    UserPick -->|"review_valid (isolated shape?)"| ShapeLearn{"isolated == true (shape-only, no attachments, no payment, no asks, dmarc=pass, no veto)?"}
    ShapeLearn -->|"Yes"| Learned["outcome='learned' (remembers exact isolated pattern)"]
    ShapeLearn -->|"No"| NotElig["outcome='not_eligible' (approval still restores mail; no shape pattern saved)"]

    UserPick -->|"review_spam"| SpamJunk["Queue spam_to_junk (if manual Junk enabled) + block sender only after verified move"]
    UserPick -->|"review_self"| SelfClose["Close decision only; no IMAP or learning changes"]
```

### Authentication matrix across automatic vs. manual payment flows

| Auth state | Website IBAN verify (`web_verify`) | Auto-observe 1st IBAN (`iban_context_ok`) | Manual portal anchor (`review_valid_anchor`) | Repeat invoice matching `verified` anchor |
| --- | --- | --- | --- | --- |
| `dmarc=pass` (and `dkim=pass`) | Allowed | Allowed | Allowed | Allowed |
| `dmarc=pass` (`dkim != pass`) | Allowed | Blocked (`dkim=pass` required) | Allowed | Blocked (`dkim=pass` required) |
| `dmarc=none`, `dkim=pass`, `dkim_aligned=True` | **Blocked** (tool hidden from prompt) | **Blocked** | **Allowed** | **Allowed** |
| `dmarc=none`, `dkim=pass`, `dkim_aligned=False` (ESP/3rd-party) | **Blocked** | **Blocked** | **Blocked** | **Blocked** |
| `dmarc=none`, `dkim=pass`, `dkim_aligned` missing (pre-upgrade row) | **Blocked** | **Blocked** | **Blocked** | **Blocked** |
| `dmarc=fail` (any DKIM) | **Blocked** | **Blocked**\* | **Blocked** | **Blocked**\* |
| `local_submission=True` or `local_mta_injected=True` | Blocked (non-public/not dmarc=pass) | Allowed | Allowed (unless `dmarc=fail`) | Allowed |

*\*Precedence note: Python (`dokimasia/bills.py` and `dokimasia/investigator.py`) evaluates `local_submission` / `local_mta_injected` before checking `dmarc == "fail"` for columns 2 (`iban_context_ok`) and 4 (repeat verified anchor), whereas SQL `013-aligned-dkim-manual-anchor.sql` enforces `dmarc <> 'fail'` first for column 3 (`review_valid_anchor` stays blocked on `dmarc=fail` even for local submission).*
