# Public Open-Source Release Checklist

Before publishing a Dokimasia release to the public repository (`rvleij/dokimasia`) under **AGPL-3.0-or-later**, follow this checklist to confirm **zero secrets, personal references, or unverified regressions** are shipped.

---

## 1. Keep Private History Separate

> **CRITICAL:** Never push private development history to the public repository. Public releases are published directly on `rvleij/dokimasia`, while `scripts/export_public_release.py` provides clean release archive validation when needed.

---

## 2. Run Privacy Audit, Pack Validation & Full Test Suite

```bash
# 1. Confirm zero secrets or private references and pass Ruff linting:
ruff check dokimasia scripts tests
python3 scripts/oss_privacy_audit.py --strict-export

# 2. Validate community detection packs & run the 28-case offline replay benchmark:
python3 scripts/validate_detection_packs.py --json
python3 scripts/replay_gap_suite.py --benchmark

# 3. Run the full isolated disposable PostgreSQL + pgvector test suite:
python3 scripts/test_disposable_pg.py
```

*(To test a clean staged release tarball, run `python3 scripts/export_public_release.py --out /tmp/dokimasia-export --run-tests`.)*

---

## 3. Tag & Publish `vYYYY.M.N` (After Explicit Approval)

For a hotfix use the complete `vYYYY.M.N.P` throughout, including the
optional fourth part in the tag, version checks and notes filename.
Image tags omit the `v`. The image workflow does **not** create a GitHub
Release. After image publication, prepare the GitHub Release against the
existing tag using `docs/releases/<tag>.md` as the body. Check that the
pinned upgrade links open on GitHub and that app, extractor and attested
tags match the release commit. Publish only with explicit approval.

For v2026.12.19.1 include [the bridge instructions](releases/v2026.12.19.1.md).
Use the reviewed promotion merge on `main` as the release commit. A feature
branch based on `dev` can have exactly the previous release's files without
including its merge commit. After promotion, set `RELEASE_SHA` to the full
approved merge commit ID and `RELEASE_TAG` to the full tag in the current
shell. For this hotfix, set `RELEASE_TAG=v2026.12.19.1` and check that
the approved commit includes the .19 release and the new notes.

```bash
git fetch origin main &&
  test "${RELEASE_TAG:?}" = v2026.12.19.1 &&
  test "${RELEASE_SHA:?}" = "$(git rev-parse origin/main)" &&
  git merge-base --is-ancestor 'refs/tags/v2026.12.19^{commit}' "$RELEASE_SHA" &&
  git cat-file -e "$RELEASE_SHA:docs/releases/$RELEASE_TAG.md"
```

Stop if any check fails. Confirm the release commit also includes the
reviewed fixes, the upgrade guides and the four-part version. Check the release body against the tag
before publishing. Do not tag an intermediate worktree commit.

Before advancing either channel to a new host schema, confirm bridge
adoption on managed installations and document the missed-release path
for self-hosters. An older updater cannot enforce a required intermediate
version.

After approval, tag the exact reviewed commit and push only that tag.

```bash
test "${RELEASE_SHA:?}" = "$(git rev-parse origin/main)" &&
  git tag -a "${RELEASE_TAG:?}" -m "Dokimasia $RELEASE_TAG" "$RELEASE_SHA" &&
  git push origin "refs/tags/$RELEASE_TAG"
```

Pushing a Calendar Versioning tag (`vYYYY.M.N`) triggers `.github/workflows/release.yml`, building multi-arch (`linux/amd64`, `linux/arm64`) standard and attested images on GHCR (`ghcr.io/rvleij/dokimasia`, `ghcr.io/rvleij/dokimasia-extractor`, `ghcr.io/rvleij/dokimasia-attested`, and `ghcr.io/rvleij/dokimasia-extractor-attested`) and mirroring identical manifests and tags (`YYYY.M.N`, `YYYY.M`, `YYYY`, `latest`, `edge`, and `sha-*`) to Docker Hub (`docker.io/rvleij/dokimasia*`). *(To mirror an existing GHCR tag to Docker Hub without rebuilding, dispatch `release.yml` with `mirror_ghcr_release=vYYYY.M.N`.)*

---

## 4. Final Pre-Push Verification

- [ ] `LICENSE` is verbatim **GNU AGPL-3.0**.
- [ ] `pyproject.toml` (`version`), `dokimasia/__init__.py` (`__version__`), `compose.yaml` (`DOKIMASIA_MIGRATE_COMMIT`), and `CHANGELOG.md` entry match `vYYYY.M.N`.
- [ ] `docs/releases/<tag>.md` follows [`docs/releases/TEMPLATE.md`](releases/TEMPLATE.md): plain-language functional overview mentioning total PR count in the intro, with individual PR links grouped at the bottom.
- [ ] `ruff check dokimasia scripts tests` passes (`All checks passed!`).
- [ ] `scripts/oss_privacy_audit.py --strict-export` exits `0` (**0 findings**).
- [ ] `scripts/validate_detection_packs.py --json` and `scripts/replay_gap_suite.py --benchmark` pass.
- [ ] `scripts/test_disposable_pg.py` passes `rc=0`.
- [ ] `docker build --target runtime -f deploy/Dockerfile .` and `docker build --target runtime -f deploy/Dockerfile.extractor .` succeed without `MANIFEST_*` build arguments.
- [ ] `DOKIMASIA_ENV_FILE=.env.example docker compose config -q` succeeds for default, `attachments`, `operator`, and `-f compose.build.yaml`.
- [ ] Independent read-only code review passes against the exact candidate commit SHA.
- [ ] GitHub Actions CI (`.github/workflows/ci.yml`) and release workflow (`.github/workflows/release.yml`) pass green.
