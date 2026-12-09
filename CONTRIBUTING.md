# Contributing to Dokimasia

Thank you for your interest in contributing to **[Dokimasia](https://dokimasia.dev)**! For general questions, bug reports, or feature requests, reach out via [GitHub Issues](https://github.com/rvleij/dokimasia/issues).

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
   - The web portal (`dokimasia.card_server`) connects solely under the restricted `dokimasia_cards` PostgreSQL role and never opens IMAP connections.
   - Never allow inline secrets in `instance.toml` (`*_env` / `*_file` references only).
   - Keep mailbox boundaries strict across alerts, portal views, and A2A/investigator contexts.

---

## Development Setup

```bash
# 1. Clone and create a feature branch
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
git checkout -b feat/my-change

# 2. Run fast unit tests (no PostgreSQL required)
python3 -m unittest discover -s tests -t .

# 3. Run the full isolated PostgreSQL + pgvector test suite (requires Docker)
python3 scripts/test_disposable_pg.py

# 4. Run privacy/secrets audit & detection pack validation
python3 scripts/oss_privacy_audit.py --strict-export
python3 scripts/validate_detection_packs.py --json
```

---

## Adding Detection Packs or Brand Packs

- **Community detection packs** live under `dokimasia/packs/` (`saas_abuse_global.json`, `tactics_community.json`). Run `python3 scripts/validate_detection_packs.py --json` and `python3 scripts/replay_gap_suite.py --benchmark` to verify ReDoS safety and zero regressions.
- **Brand domain packs** live under `dokimasia/brands/` (`global.json`, `nl.json`).
- **Translations** live under `dokimasia/i18n/` (`en.py`, `nl.py`, `de.py`).

---

## SQL Migrations

- All ordered migrations live under `deploy/sql/` (`001-baseline.sql`, `002-...sql`, ...).
- Never edit an already-released migration file after release; add the next sequential numbered migration instead, and verify idempotency and grants for `dokimasia_cards`.

---

## Security Issues

Please do **not** open public GitHub issues for security vulnerabilities. Follow [`SECURITY.md`](SECURITY.md) to report vulnerabilities privately via GitHub Security Advisories.

## License

By contributing, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** as specified in [`LICENSE`](LICENSE).
