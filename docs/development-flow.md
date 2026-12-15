# Dokimasia Development & Release Flow

This document defines the standard development, code review, and release workflow for Dokimasia. If practice changes, update this document explicitly rather than silently bypassing steps.

## Branching Model

- **`main` is the release branch, not an image build record.** For attested operator deployments, the live deployed release is recorded in `deployed.json`, linking the exact candidate `git archive` commit SHA and immutable container image digest.
- **Feature branches stay short-lived** and are removed once merged.
- **`attic/<name>-<date>`** preserves superseded or rejected experiments kept outside `main`.
- **Never develop directly inside the canonical `main` checkout.** Only the final release merge updates `main` (apart from standalone docs-only updates merged after a release).

## Isolated Worktrees

Create an isolated Git worktree and feature branch for every change:

```bash
git worktree add -b feat/<id>-<slug> .worktrees/<id> HEAD
```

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

1. **Build & test:** Develop inside a worktree branch with unit and isolated PostgreSQL tests. Avoid touching compose files or SQL migrations unless required by the task.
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
2. **Independent read-only review:** Audit the **exact candidate commit SHA** against Dokimasia's safety boundaries (`\Seen` preservation, guarded `EXPUNGE`, strict rule floors, authenticated `smtp.auth=` self-mail skip, IMAP-only credentials, and privacy boundaries).
3. **Integration & merge:** Validate the candidate branch thoroughly and require explicit human approval before merging to `main` or pushing.
4. **Release (two-track model):**
   - **Packed open-source releases (CalVer `vYYYY.M.N`):** Tag a Calendar Versioning release (unpadded month, e.g. `v2026.12.4`) on `main` when shipping feature or patch batches. Pushing the tag triggers `.github/workflows/release.yml`, publishing multi-arch (`linux/amd64`, `linux/arm64`) standard and attested images to GHCR and mirroring identical manifests and tags (`YYYY.M.N`, `YYYY.M`, `YYYY`, `latest`, `sha-*`) to Docker Hub. See [`docs/public-release-checklist.md`](public-release-checklist.md).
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
