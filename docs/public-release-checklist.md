# Public Open-Source Release Checklist

Before publishing a Dokimasia release (`rvleij/dokimasia`, **AGPL-3.0-or-later**), confirm zero secrets, personal references, or regressions ship.

---

## 1. Keep Private History Separate

Never push private development history to the public repository. Use `scripts/export_public_release.py` to test clean archive exports when needed.

---

## 2. Privacy Audit, Pack Validation & Test Suite

```bash
ruff check dokimasia scripts tests
python3 scripts/oss_privacy_audit.py --strict-export
python3 scripts/validate_detection_packs.py --json
python3 scripts/replay_gap_suite.py --benchmark
python3 scripts/test_disposable_pg.py
```

*(Optional staged tarball check: `python3 scripts/export_public_release.py --out /tmp/dokimasia-export --run-tests`.)*

---

## 3. Tag & Publish `vYYYY.M.N` (or Hotfix `vYYYY.M.N.P`)

Use the reviewed `dev -> main` merge commit on `main` as `RELEASE_SHA` (or the reviewed hotfix commit on `main`), and set `RELEASE_TAG=vYYYY.M.N` (or `vYYYY.M.N.P` for hotfixes). Image tags omit the `v`.

```bash
git fetch origin main &&
  test "${RELEASE_SHA:?}" = "$(git rev-parse origin/main)" &&
  git merge-base --is-ancestor "refs/tags/${PREV_TAG:?}^{commit}" "$RELEASE_SHA" &&
  git cat-file -e "$RELEASE_SHA:docs/releases/$RELEASE_TAG.md"
```

After explicit human approval, tag and push only the exact reviewed commit:

```bash
test "${RELEASE_SHA:?}" = "$(git rev-parse origin/main)" &&
  git tag -a "${RELEASE_TAG:?}" -m "Dokimasia $RELEASE_TAG" "$RELEASE_SHA" &&
  git push origin "refs/tags/$RELEASE_TAG"
```

Pushing `vYYYY.M.N[.P]` triggers `.github/workflows/release.yml`, publishing multi-arch (`linux/amd64`, `linux/arm64`) standard and attested images to GHCR and mirroring identical tags (`YYYY.M.N[.P]`, `YYYY.M`, `YYYY`, `latest`, `edge`, `sha-*`) to Docker Hub. Afterward, create the GitHub Release on that tag using `docs/releases/<tag>.md` as the body.

---

## 4. Final Pre-Push Verification

- [ ] `LICENSE` is verbatim **GNU AGPL-3.0**.
- [ ] `pyproject.toml` (`version`), `dokimasia/__init__.py` (`__version__`), `compose.yaml` (`DOKIMASIA_MIGRATE_COMMIT`), and `CHANGELOG.md` match `vYYYY.M.N[.P]`.
- [ ] `docs/releases/<tag>.md` follows [`docs/releases/TEMPLATE.md`](releases/TEMPLATE.md): plain language grouped by functionality, total PR count in intro, individual PR links at bottom.
- [ ] `ruff check dokimasia scripts tests` passes.
- [ ] `scripts/oss_privacy_audit.py --strict-export` exits `0` (**0 findings**).
- [ ] `scripts/validate_detection_packs.py --json` and `scripts/replay_gap_suite.py --benchmark` pass.
- [ ] `scripts/test_disposable_pg.py` passes (`rc=0`).
- [ ] `docker build --target runtime -f deploy/Dockerfile .` and `docker build --target runtime -f deploy/Dockerfile.extractor .` succeed without `MANIFEST_*` build args.
- [ ] `DOKIMASIA_ENV_FILE=.env.example docker compose config -q` passes for default, `attachments`, `operator`, `deploy/compose.auto-update.yaml`, and `-f compose.build.yaml`.
- [ ] Independent read-only `code-review` passes against the exact candidate commit SHA.
- [ ] GitHub Actions CI (`.github/workflows/ci.yml`) and release workflow (`.github/workflows/release.yml`) pass green.
