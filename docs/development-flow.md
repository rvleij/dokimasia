# Dokimasia Development & Release Flow

This document defines the standard development, code review, and release workflow for Dokimasia. If practice changes, update this document explicitly rather than silently bypassing steps.

## Branching Model

- **`dev` is the protected development staging branch:** Routine features, non-urgent bugfixes, and scheduled Dependabot version-update PRs (`target-branch: "dev"` in `.github/dependabot.yml`) merge into `dev` first via pull requests. `dev` runs fast validation (`lint-and-unit`, `disposable-pg-suite`, and CodeQL) without container builds or image publishing, allowing small fixes and dependency bumps to batch cleanly without churning `:edge` (container builds and Trivy CVE scans still gate `dev -> main`). `dev` is protected against deletions (`allow_deletions: false`) so repository-level branch auto-cleanup never removes it.
- **`main` is the GitHub default and release branch, not an image build record.** Promoting `dev -> main` runs full multi-arch `docker-build` (`amd64` + `arm64`), `verify-bootstrap.sh`, and Trivy CVE scans, and publishes `:edge` + `:sha-<40hex>` images (stable `vYYYY.M.N` tags on `main` advance both `:latest` and `:edge`). For attested operator deployments, the live deployed release is recorded in `deployed.json`, linking the exact candidate `git archive` commit SHA and immutable container image digest.
- **Always promote `dev -> main` with a regular merge commit (never squash `dev -> main`):** Keeping `dev`'s tip in `main`'s commit ancestry prevents repeat conflicts on future promotions and keeps `auto_update`'s strict fast-forward check intact. (Short-lived feature/fix PRs into `dev` may merge or squash freely.)
- **Direct-to-`main` exceptions (`main -> dev` back-merge):** Urgent production hotfixes, Dependabot security-update PRs when GitHub targets the default branch directly, release version bumps (`chore/release-vYYYY.M.N`), and standalone docs-only updates (§5) may target `main` directly, followed by a `main -> dev` merge PR to keep `dev` synchronized.
- **Feature branches stay short-lived** and are removed once merged.
- **`attic/<name>-<date>`** preserves superseded or rejected experiments kept outside `dev` and `main`.
- **Never develop directly inside canonical `main` or `dev` checkouts.** Only PR merges update `dev` and `main` (and release cutovers fast-forward local `main` together with container cutover).

## Isolated Worktrees

Create an isolated Git worktree and feature branch off `origin/dev` for every normal change:

```bash
git worktree add -b feat/<id>-<slug> .worktrees/<id> origin/dev
```

*(Branch from `origin/main` only for direct-to-`main` urgent hotfixes or standalone docs-only updates.)*

- **Why isolated worktrees:** Multiple contributors or agents working in the same checkout can overwrite each other's changes or interfere with releases.
- **Secrets stay outside Git:** Worktrees share repository history but not untracked local files. Never commit `.env`, `.env.portal`, `config/instance.toml`, or `config/mailboxes/*.toml`.
- **Read-only tasks** (audits, metrics, code reviews) should inspect a detached checkout or clean read-only directory.

## Parallel Work Rules

| Combination | Allowed in parallel? | Rationale |
|---|---|---|
| Backend/portal feature + unrelated bugfix | **Yes** | Separate code paths; low conflict risk |
| Two features changing both backend and portal | **No** | Overlapping changes cause semantic merge conflicts |
| Disjoint subsystems (portal vs. mail worker vs. rules) | **Yes** | Non-overlapping files |
| Dokimasia + another repository | **Yes, always** | Separate repository, worktree, and container images |
| Two branches editing `compose.yaml` or compose overlays | **No** | Keep one owner per batch to avoid conflicting service definitions |
| Two branches adding SQL migrations under `deploy/sql/` | **No, unless sequence numbers are coordinated** | Concurrent migration numbers collide conceptually even if Git merges both files |

Limit parallel work by **merge surface area**, not branch count. When splitting tasks, divide by file ownership.

## Delivery Chain

1. **Build & test:** Develop inside a worktree branch with lint, unit, and isolated PostgreSQL tests. Avoid touching compose files or SQL migrations unless required by the task.
   ```bash
   # Lint checks (Ruff)
   ruff check dokimasia scripts tests

   # Fast local unit tests (no PostgreSQL required)
   python3 -m unittest discover -s tests -t .

   # Full isolated disposable PostgreSQL + pgvector suite (requires Docker)
   python3 scripts/test_disposable_pg.py

   # Optional coverage report (CI publishes this non-blocking Markdown table in the GitHub Job Summary)
   python3 scripts/test_disposable_pg.py --coverage

   # Privacy/secrets audit, detection pack validation & 28-case replay benchmark
   python3 scripts/oss_privacy_audit.py --strict-export
   python3 scripts/validate_detection_packs.py --json
   python3 scripts/replay_gap_suite.py --benchmark
   ```
2. **Independent read-only review:** Run the dedicated read-only `code-review` audit against the **exact candidate commit SHA** both before merging any feature/fix PR into `dev` and as a **final batch audit on `dev -> main`** (checking cross-PR interactions, SQL migration sequencing, and `compose.yaml` overlaps) before merging into `main` or deploying. Verify all Dokimasia safety boundaries (`\Seen` preservation, guarded `EXPUNGE`, strict rule floors, authenticated `smtp.auth=` self-mail skip, IMAP-only credentials, and privacy boundaries).
3. **Integration & merge:**
   - **Feature / bugfix -> `dev`:** Validate locally, pass `dev` CI (`changes`, `lint-and-unit`, `disposable-pg-suite`, CodeQL — no container build) and per-PR `code-review`, and require explicit human approval before pushing or merging to `dev`. On pure documentation PRs, the `changes` fast-path keeps `lint-and-unit` running and short-circuits heavy disposable-PG and container/Trivy work so required checks stay green without wasting CI time.
   - **Batch promotion `dev -> main`:** Open a `dev -> main` PR when ready to publish `:edge` or prepare a release, pass full multi-arch CI (`docker-build`, `verify-bootstrap.sh`, Trivy) and the batch `code-review` audit, and merge using a **regular merge commit** after explicit human approval.
4. **Release (two-track model):**
   - **Packed open-source releases (CalVer `vYYYY.M.N`):** Tag a Calendar Versioning release (unpadded month, e.g. `v2026.12.4`) on `main` when shipping feature or patch batches. Pushing the tag triggers `.github/workflows/release.yml`, publishing multi-arch (`linux/amd64`, `linux/arm64`) standard and attested images to GHCR and mirroring identical manifests and tags (`YYYY.M.N`, `YYYY.M`, `YYYY`, `latest`, `edge`, `sha-*`) to Docker Hub. See [`docs/public-release-checklist.md`](public-release-checklist.md).
   - **Between releases (`:edge` / `:sha-<40hex>`):** Merging to `main` publishes `:edge` and immutable `:sha-<40hex>` images without advancing `:latest`. Deployments can apply intermediate fixes immediately via `scripts/dokimasia-release-train.py release --branch origin/main --pull-image` (attested) or `DOKIMASIA_IMAGE_TAG=edge` (standard Compose).
   - **Attested operator deployments:** Follow the sequence below and [`docs/release-playbook.md`](release-playbook.md).

## Mandatory Release Sequence (Attested Operator Deployments)

Two non-runtime CLIs manage verification and attested cutovers:
- `python3 scripts/test_disposable_pg.py` — fast, network-isolated (`--network none`) disposable PostgreSQL + pgvector test runner (`fsync=off`, neutral container name `pg-disposable-*`).
- `python3 scripts/dokimasia-release-train.py pull|pull-extractor|build|build-extractor|release|proof` — automates the attested release chain (`release --pull-image` or clean `git archive` build before updating `main`, followed by `ff-only`, deploy, migrate, verify, integrity check, and proof).

1. **Pull & verify attested image (or build from clean `git archive`):** Keep `main` on the deployed predecessor while verifying the candidate image (pass `--run-tests` only when releasing an un-CI'd local branch). Never build attested images from a dirty working tree.
2. **Swap source and deploy together:** Under the shared deployment lock, fast-forward `main` (`git merge --ff-only <candidate>`) and immediately deploy the verified image without pausing in between.
3. **`main` trails the candidate image until cutover:** Release proof binds the candidate archive SHA and image digest rather than a prematurely fast-forwarded `main`.
4. **Verify — or roll back source and image together:** `scripts/dokimasia-deploy.py verify` must exit `0` with `{"failures": []}`, and `python3 -m dokimasia.integrity check` must report healthy across all configured units. On failure, roll back **both** `main` and the running containers together.
5. **Keep docs-only commits outside attested release candidates:** Documentation updates change Git commit hashes and therefore shift source manifests. Land docs-only commits on `main` outside active attested rollouts — documentation does not affect runtime integrity manifests or require container rebuilds.

### Why `main` Advances Only at Cutover

Health probes compare the mounted checkout against the manifest baked into running containers. Fast-forwarding `main` while an older container is still running creates immediate divergence and triggers a drift alert. Advancing `main` only at cutover keeps integrity alerts accurate.
