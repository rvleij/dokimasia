# Contributing to Dokimasia

Thank you for contributing to **[Dokimasia](https://dokimasia.dev)**! For general questions, bug reports, or feature requests, reach out via [GitHub Issues](https://github.com/rvleij/dokimasia/issues).

## Core Safety Invariants (Non-Negotiable)

Every pull request must preserve Dokimasia's foundational safety boundaries:

1. **Zero SMTP / Outbound Mail Capability:** Never add SMTP sending, autonomous replies, or outbound credentials.
2. **Non-Destructive IMAP Operations:**
   - All inbox/thread/Sent/backfill reads must use read-only `EXAMINE` + `BODY.PEEK[]` — never modify `\Seen`.
   - Never overwrite human-set `\Flagged`.
   - Quarantine moves must verify the destination `Message-ID` before running guarded `EXPUNGE`.
   - Never auto-move mail to `Junk` — only an explicit human click in the portal may queue a move to `Junk`.
3. **Monotonic Deterministic Safety Floor:** Preserve `final = max(model_verdict, rule_floor)`. Prompt injection inside an untrusted email must never lower a hard rule floor or payment/IBAN deviation floor.
4. **Least-Privilege Portal & Privacy Isolation:**
   - The web portal connects solely under the restricted `dokimasia_cards` PostgreSQL role and never opens IMAP connections.
   - Never allow inline secrets in `instance.toml` (`*_env` / `*_file` references only).
   - Keep mailbox boundaries strict across alerts, portal views, and investigation/A2A contexts.

---

## Product Vision & Anti-Hardcoding Discipline

Every feature and bug fix must align with Dokimasia's core architecture (see [`docs/architecture.md`](docs/architecture.md)):

- **Deterministic checks act as sensors and context for AI:** Use deterministic code to gather verified facts, lookups, mailbox profiles, baselines, and historical data from PostgreSQL and read-only IMAP.
- **Let AI judge contextual threat:** When those sensors indicate investigation is warranted, trigger the unified Investigator and let the AI weigh the full context to determine the threat level.
- **Keep non-lowerable floors narrow:** Preserve the documented non-lowerable safety invariants and compound risk vetoes; keep contextual and behavioral cues lowerable by a grounded Investigator rather than piling on new hard floors.
- **No single-domain or single-case hardcoded patches:** Do not fix false positives or edge cases with domain-specific allowlists, sender hacks, or brittle one-off rules. Build general mechanisms that improve sensors, context, or AI reasoning across all domains and mailbox types.

---

## Development Setup

Open pull requests for features and bugfixes against **`dev`** (docs-only updates and urgent security hotfixes may target `main`).

```bash
# 1. Clone and create a feature branch off dev
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
git fetch origin dev
git checkout -b feat/my-change origin/dev

# 2. Run fast unit tests (no PostgreSQL required)
python3 -m unittest discover -s tests -t .

# 3. Run the full isolated PostgreSQL + pgvector test suite (requires Docker)
python3 scripts/test_disposable_pg.py

# 4. Run Ruff lints, privacy/secrets audit & detection pack validation
ruff check dokimasia scripts tests
python3 scripts/oss_privacy_audit.py --strict-export
python3 scripts/validate_detection_packs.py --json
```

---

## Adding Detection Packs, Brand Packs, or Translations

- **Community detection packs** live under `dokimasia/packs/` (such as SaaS abuse domains, community tactic rules, and regional taxonomy packs). Run `python3 scripts/validate_detection_packs.py --json` and `python3 scripts/replay_gap_suite.py --benchmark` to verify schema safety, ReDoS protection, and zero regressions.
- **Brand domain packs** live under `dokimasia/brands/`.
- **Translations** live under `dokimasia/i18n/` (`en`, `nl`, `de`).

---

## SQL Migrations

- Ordered database migrations live under `deploy/sql/`.
- Never edit an already-released migration file after release; add the next sequential numbered migration instead, and verify idempotency alongside read/portal grants for `dokimasia_cards`.

---

## Security Issues

Please do **not** open public GitHub issues for security vulnerabilities. Follow [`SECURITY.md`](SECURITY.md) to report vulnerabilities privately via GitHub Security Advisories.

## License

By contributing, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** as specified in [`LICENSE`](LICENSE).
