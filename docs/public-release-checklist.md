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

```bash
git tag -a vYYYY.M.N -m "Dokimasia vYYYY.M.N"
git push origin main
git push origin vYYYY.M.N
```

Pushing a Calendar Versioning tag (`vYYYY.M.N`) triggers `.github/workflows/release.yml`, building multi-arch (`linux/amd64`, `linux/arm64`) standard and attested images on GHCR (`ghcr.io/rvleij/dokimasia`, `ghcr.io/rvleij/dokimasia-extractor`, `ghcr.io/rvleij/dokimasia-attested`, and `ghcr.io/rvleij/dokimasia-extractor-attested`) and mirroring identical manifests and tags (`YYYY.M.N`, `YYYY.M`, `YYYY`, `latest`, `edge`, and `sha-*`) to Docker Hub (`docker.io/rvleij/dokimasia*`). *(To mirror an existing GHCR tag to Docker Hub without rebuilding, dispatch `release.yml` with `mirror_ghcr_release=vYYYY.M.N`.)*

---

## 4. Final Pre-Push Verification

- [ ] `LICENSE` is verbatim **GNU AGPL-3.0**.
- [ ] `pyproject.toml` (`version`), `dokimasia/__init__.py` (`__version__`), `compose.yaml` (`DOKIMASIA_MIGRATE_COMMIT`), and `CHANGELOG.md` entry match `vYYYY.M.N`.
- [ ] `ruff check dokimasia scripts tests` passes (`All checks passed!`).
- [ ] `scripts/oss_privacy_audit.py --strict-export` exits `0` (**0 findings**).
- [ ] `scripts/validate_detection_packs.py --json` and `scripts/replay_gap_suite.py --benchmark` pass.
- [ ] `scripts/test_disposable_pg.py` passes `rc=0`.
- [ ] `docker build --target runtime -f deploy/Dockerfile .` and `docker build --target runtime -f deploy/Dockerfile.extractor .` succeed without `MANIFEST_*` build arguments.
- [ ] `DOKIMASIA_ENV_FILE=.env.example docker compose config -q` succeeds for default, `attachments`, `operator`, and `-f compose.build.yaml`.
- [ ] Independent read-only code review passes against the exact candidate commit SHA.
- [ ] GitHub Actions CI (`.github/workflows/ci.yml`) and release workflow (`.github/workflows/release.yml`) pass green.
