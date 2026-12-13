# Dokimasia Development & Release Flow (Option B)

This document defines the standard development, review, and release workflow for Dokimasia. If practice diverges from this document, update this file explicitly rather than silently bypassing the process.

## Branching Model

- **`main` is the production/release line, not the attestation record.** For attested operator deployments, the running release is recorded in `deployed.json`, and release proof applies to the exact candidate `git archive` SHA and immutable image digest.
- **Feature branches are short-lived** (hours to days) and deleted after merge.
- **`attic/<name>-<date>`** archives work intentionally kept off `main` (e.g., rejected or superseded security experiments).
- **Never develop features directly in the canonical `main` checkout.** Only the release step writes to `main` (aside from standalone docs-only commits merged after a live rollout).

## Isolated Worktrees

Create an isolated Git worktree and dedicated feature branch for every task:

```bash
git worktree add -b feat/<id>-<slug> .worktrees/<id> HEAD
```

- **Why isolated worktrees:** Two contributors or agents editing the same working tree can overwrite each other's commits or accidentally revert a concurrent fix during release.
- **Untracked files and secrets:** A worktree inherits `.git` history but **not** untracked local files from the canonical checkout. Secrets stay outside Git (`.env`, `.env.portal`, `config/instance.toml`, `config/mailboxes/*.toml`) and are never committed.
- **Read-only work** (audits, metrics, code reviews) may run in a detached checkout or read-only directory.

## Parallel Work Rules

| Combination | Allowed in parallel? | Rationale |
|---|---|---|
| Feature (backend + portal) + unrelated bugfix | **Yes** | Disjoint code paths; low merge-conflict risk |
| Two features touching both backend and portal | **No** | Overlapping edits create semantic merge conflicts that outweigh parallelism |
| Separate subsystems (portal vs. daemon vs. detection rules) | **Yes** | File sets do not overlap |
| Dokimasia + another repository | **Yes, always** | Separate repo, worktree, and container image |
| Two branches editing `compose.yaml` (or compose overlays) | **No** | Keep a single owner per batch to avoid conflicting service/tag pins |
| Two branches adding SQL migrations under `deploy/sql/` | **No, unless sequence numbers are coordinated** | Git merges two new migration files cleanly even when their DDL conflicts |

The limiting factor is **merge surface area**, not the number of branches. When in doubt, split by file ownership rather than by feature label.

## Delivery Chain

1. **Build & test:** Develop on a dedicated worktree branch with unit and PostgreSQL integration tests. Avoid modifying compose files or adding SQL migrations unless explicitly scoped to the task.
   ```bash
   # Fast local unit tests (no PostgreSQL required)
   python3 -m unittest discover -s tests -t .

   # Full isolated disposable PostgreSQL + pgvector suite (requires Docker)
   python3 scripts/test_disposable_pg.py

   # Privacy/secrets audit, detection pack validation & 28-case replay benchmark
   python3 scripts/oss_privacy_audit.py --strict-export
   python3 scripts/validate_detection_packs.py --json
   python3 scripts/replay_gap_suite.py --benchmark
   ```
2. **Independent read-only review:** Audit the **exact candidate commit SHA** (detached checkout, not an unverified working tree or verbal summary) against Dokimasia's safety invariants (`\Seen` preservation, guarded `EXPUNGE`, `final = max(model_verdict, rule_floor)`, authenticated `smtp.auth=` skip-review, IMAP-only credentials, privacy isolation).
3. **Integration & merge:** Merge on an isolated integration/PR branch, re-run the full verification suite on the merged tree, and require explicit human approval before merging to `main` or pushing.
4. **Release (two-track model):**
   - **Packed open-source releases (CalVer `vYYYY.M.N`):** Tag a Calendar Versioning release (`vYYYY.M.N`, unpadded month, e.g. `v2026.12.1`) on `main` when shipping features, UX changes, or accumulated patch batches. Pushing the tag triggers `.github/workflows/release.yml`, publishing multi-arch (`linux/amd64`, `linux/arm64`) runtime and attested images to GHCR (`ghcr.io/rvleij/dokimasia`, `ghcr.io/rvleij/dokimasia-extractor`, `ghcr.io/rvleij/dokimasia-attested`, and `ghcr.io/rvleij/dokimasia-extractor-attested`) and mirroring identical multi-arch manifests and tags (`YYYY.M.N`, `YYYY.M`, `YYYY`, `latest`, `sha-*`) to Docker Hub (`docker.io/rvleij/dokimasia*`). See [`docs/public-release-checklist.md`](public-release-checklist.md).
   - **Frequent small fixes between releases (`:edge` / `:sha-<40hex>`):** Every merge to `main` automatically publishes `:edge` and immutable `:sha-<40hex>` images (runtime + attested) **without** moving `:latest`. Production deployments can pick up small fixes right away via `scripts/dokimasia-release-train.py release --branch origin/main --pull-image` (attested `:sha-<40hex>`) or `DOKIMASIA_IMAGE_TAG=edge` (standard Compose), then roll accumulated fixes into the next CalVer tag when ready.
   - **Attested operator deployments:** Follow the mandatory release sequence below and in [`docs/release-playbook.md`](release-playbook.md).

## Mandatory Release Sequence (Attested Operator Deployments)

Two non-runtime operator CLIs automate verification and attested cutovers:
- `python3 scripts/test_disposable_pg.py` — fast, network-isolated (`--network none`) disposable PostgreSQL + pgvector test runner (`fsync=off`, neutral container name `pg-disposable-*`).
- `python3 scripts/dokimasia-release-train.py pull|pull-extractor|build|build-extractor|release|proof` — enforces the mandatory sequence (pulling and cryptographically verifying prebuilt attested GHCR images via `release --pull-image` — or building locally from clean `git archive` — before touching `main`, followed by uninterrupted `ff-only` → `deploy` → `migrate` → `verify` → `integrity` → full close-out proof).

1. **Pull & verify prebuilt attested GHCR image (or build from an immutable candidate archive):** Leave the production checkout and `main` on the currently deployed predecessor while pulling `ghcr.io/rvleij/dokimasia-attested:sha-<40hex>` via `release --pull-image` (preferred — verifies all seven `MANIFEST_*` labels, `org.opencontainers.image.revision`, `EXTRACTOR_SOURCE_SHA`, `/app/build-manifest.json` against clean `git archive`, and UID `10001` readability without building locally) or building locally from clean `git archive`. (Pass `--run-tests` when releasing an un-CI'd local branch.) Never build attested images directly from a dirty working tree.
2. **Swap source and deploy uninterrupted:** Verify the predecessor before swapping source. Under the shared `watch.lock`, run `git merge --ff-only <candidate>` on `main` immediately followed by deploying the already-built image. Do not pause or run separate tests between the source swap and container recreation. The deploy step updates the operator record (`deployed.json`).
3. **`main` intentionally trails the candidate image until cutover:** Release proof binds the candidate archive SHA and immutable image digest, not a premature `main` head.
4. **Verify — and roll back source and image together on failure:** `scripts/dokimasia-deploy.py verify` must exit `0` with `{"failures": []}`, and `dokimasia.integrity check` must confirm all configured units are healthy. On a red `verify`, roll back **both** `main` and the running image to the predecessor so source, `deployed.json`, and running containers match again. Never leave candidate source checked out above a rolled-back image.
5. **Keep docs-only commits outside attested release candidates:** A documentation commit changes the Git SHA and therefore shifts attestation metadata. Land documentation updates as standalone docs-only commits on `main` after a live release. Docs are excluded from runtime manifests and do not require re-attesting or redeploying containers.

### Why Source Swaps Only at Deploy Time

`ops` health checks compare the mounted source tree against the build manifest baked into the running container image. Fast-forwarding `main` while the previous image is still running is **by definition** drift and triggers an `unrecorded-drift` health alert. Keeping `main` pinned to the deployed image until cutover keeps health alerts trustworthy and actionable.
