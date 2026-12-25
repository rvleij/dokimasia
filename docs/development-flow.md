# Dokimasia Development & Release Flow

This document defines the standard development, code review, and release workflow for Dokimasia.

## Branching Model

- **`dev` is the staging branch:** Routine features, non-urgent bugfixes, and scheduled Dependabot updates merge into `dev` via pull requests. `dev` runs fast CI (`lint-and-unit`, `disposable-pg-suite`, CodeQL) without container publishing.
- **`main` is the release branch:** Promoting `dev -> main` runs multi-arch `docker-build` (`amd64` + `arm64`), `verify-bootstrap.sh`, and Trivy scans, publishing `:edge` and `:sha-<40hex>` images (`vYYYY.M.N[.P]` tags advance `:latest` as well).
- **Always promote `dev -> main` with a regular merge commit (never squash `dev -> main`):** Keeping `dev` in `main`'s history avoids repeat merge conflicts and preserves strict fast-forward checks.
- **Direct-to-`main` exceptions (`main -> dev` back-merge):** Urgent hotfixes, security Dependabot PRs targeting `main`, release version bumps, and standalone docs-only commits (§5) may target `main`, followed by a `main -> dev` merge PR.
- **Never develop directly in canonical `main` or `dev` checkouts.** Use isolated Git worktrees (`.worktrees/<id>`).

## Isolated Worktrees

Create an isolated worktree off `origin/dev` for every normal change (branch from `origin/main` only for direct hotfixes or standalone docs-only commits):

```bash
git worktree add -b feat/<id>-<slug> .worktrees/<id> origin/dev
```

Keep secrets (`.env`, `.env.portal`, `config/instance.toml`, `config/mailboxes/*.toml`) outside Git.

## Parallel Work Rules

| Combination | Parallel safe? | Rationale |
|---|---|---|
| Backend/portal feature + unrelated bugfix | **Yes** | Disjoint files |
| Two features changing both backend and portal | **No** | Semantic merge conflicts |
| Disjoint subsystems (portal vs. worker vs. rules) | **Yes** | Non-overlapping files |
| Two branches editing `compose.yaml` or overlays | **No** | Conflicting service definitions |
| Two branches adding SQL migrations in `deploy/sql/` | **No (unless numbers coordinated)** | Sequential migration numbers collide |

## Delivery Chain

1. **Build & test in a worktree:**
   ```bash
   ruff check dokimasia scripts tests
   python3 -m unittest discover -s tests -t .
   python3 scripts/test_disposable_pg.py
   python3 scripts/oss_privacy_audit.py --strict-export
   python3 scripts/validate_detection_packs.py --json
   python3 scripts/replay_gap_suite.py --benchmark
   ```
   *(For scoring, baseline, or triage changes, also run `python3 scripts/replay_false_positives.py`.)*
2. **Independent read-only review:** Run the read-only `code-review` audit against the **exact candidate commit SHA** before merging into `dev` and as a final batch audit on `dev -> main` before merging or releasing.
3. **Merge (with explicit human approval):**
   - **Feature / fix -> `dev`:** Pass CI (`changes` fast-paths pure docs PRs so heavy PG/Docker jobs skip safely) and `code-review`.
   - **Batch promotion `dev -> main`:** Pass full multi-arch CI + Trivy and batch `code-review`, then merge via a **regular merge commit**.
4. **Release (two-track model):**
   - **CalVer releases (`vYYYY.M.N` or `vYYYY.M.N.P`):** Tag on `main` to publish multi-arch standard and attested images to GHCR and Docker Hub ([`docs/public-release-checklist.md`](public-release-checklist.md)).
   - **Between releases (`:edge` / `:sha-<40hex>`):** Merges to `main` publish `:edge` without advancing `:latest`.

## Mandatory Release Sequence (Attested Operator Deployments)

Managed via `scripts/test_disposable_pg.py` and `scripts/dokimasia-release-train.py` (`pull|pull-extractor|build|build-extractor|release|proof`):

1. **Verify candidate image before touching `main`:** Keep `main` on the deployed predecessor while pulling/building and verifying the candidate image (never build from a dirty tree).
2. **Swap source and deploy together:** Under `watch.lock`, fast-forward `main` (`git merge --ff-only <candidate>`) and deploy immediately.
3. **Verify or roll back together:** `scripts/dokimasia-deploy.py verify` must exit `0` (`{"failures": []}`) and `dokimasia.integrity check` must report `ok`; on failure, roll back **both** `main` and containers together.
4. **Keep docs-only commits outside attested release candidates:** Documentation updates change Git commit hashes without changing runtime manifests — land docs-only commits on `main` outside active attested rollouts.

*Why `main` trails until cutover:* Health probes compare the mounted checkout against the manifest baked into running containers; advancing `main` early triggers intentional drift alerts.
