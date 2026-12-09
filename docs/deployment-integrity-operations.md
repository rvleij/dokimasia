# Component Integrity — Attested Operator Release Contract

> **Scope:** The default open-source Dokimasia stack ([`compose.yaml`](../compose.yaml)) runs without Docker socket access and uses prebuilt GHCR images. This contract governs optional **attested operator deployments** (`--profile operator`) running `dokimasia.integrity`, `scripts/dokimasia-release.py`, and the independent deploy-watch supervisor (`scripts/dokimasia-deploy-watch.py`).

## Evidence & Audit

`python -m dokimasia.integrity check --dry-run --json` writes nothing.
Normal checks persist only `/state/integrity.json`. Registered-but-absent runtime
files are null entries; unreadable files, unresolved modules, missing source,
invalid history, and missing image evidence are `unproven` (exit `1`).
A component-external source edit cannot change a daemon manifest.

The historical `deployment-expected.json` and `deployment-expected-history.jsonl`
are an audit pair:
- `correct` appends an administrative invalidity event addressed by the original record's canonical SHA-256. It neither deletes nor supersedes the record.
- `observe` appends current image/container/start identity with `hold=false`; it is **not** a rollback pin and does not block a subsequent authorized release.
- The original JSON stays byte-identical during both operations. Missing or corrupt history fails closed. An already-corrected record cannot be replayed as a hold.
- `record` is reserved for explicit planned rollback pins; these remain degraded if runtime source is behind, never silently green.

All three writing commands require `--expect-image-id sha256:<64 hex>` and
`--expect-container-id <64 hex>`, including preview. Apply refuses stale intent;
it inspects before collection and again before persistence. Collection executes by
immutable container ID and compares ID, image, and start timestamp afterwards.

All authorized deployment lifecycle operations and record applies must hold the
same cooperative lock as `deploy-watch` (`watch.lock`, configurable via
`DOKIMASIA_DEPLOY_LOCK` for offline tests). The CLI opens the pre-existing lock
read-only, acquires `LOCK_EX`, validates expected identity before creating its
own lock/state, then holds both through persistence. This is cooperative
serialization: raw Docker access bypassing this contract is root-equivalent and
cannot be made transactional with a filesystem by this CLI. Do not start
competing rollout workers or run ad-hoc Docker lifecycle commands. An interrupted
two-file pin write surfaces as a loud history/active mismatch rather than being
silently repaired; preserve evidence and perform explicit administrative
reconciliation.

## Uniform Release Policy

All managed application units share a single release lane. Full checks report red
with `release-image-mismatch` if their live immutable image IDs differ, even when
individual component source hashes match. PostgreSQL is excluded (digest-pinned
separately). An explicit `--unit` check is a diagnostic subset, not release
acceptance; acceptance always uses the full check. A rolling cutover is
intentionally transiently red — never suppress that by altering holds, `RED`,
watch settings, or watermarks.

Each application service uses the same `dokimasia:deploy-YYYYMMDD-<source sha>`
tag in the operator Compose stack while preserving the separately digest-pinned
PostgreSQL image. Build from a committed `git archive` source tree, compute the
`MANIFEST_*` build arguments from that exact tree, attach revision/manifest
labels, test the image offline, and only then cut over `ops`, `status`,
`watchdog`, `portal`, and each mailbox daemon. Preserve per-user UIDs, env-file
paths, config/state mounts, and container hardening. Verify image identity, HTTP
health, post-start `mode=move` polls, and non-destructive tripwire evidence at
each step. Retain rollback snapshots, release timestamps, and transition evidence.

## Append-Only Supervisor Authorization

`watch-settings.new_image` is a protected legacy pin and is not edited for normal
releases. The supervisor receives `DOKIMASIA_RELEASE_HISTORY` pointing at the
append-only `release-history.jsonl` journal. Initialize this journal **once** as
an empty, operator-owned file before activation; never truncate or recreate it on
retries. Missing, unreadable, partial, or invalid journals fail closed. An empty
journal preserves the original image guard (no authorization means no new image).

Operator workflow:
1. `python3 scripts/dokimasia-release.py preview --tag <RELEASE> --evidence <ABSOLUTE_TEST_REPORT> > plan.json`
2. `python3 scripts/dokimasia-release.py authorize --plan plan.json`
3. `python3 scripts/dokimasia-release.py apply --user <MAILBOX>` for each configured mailbox.

`preview` captures full old/new image IDs, revision, release tag, preconditions,
evidence, owner, shared lock, and all live mailbox container identities.
`authorize` rechecks those exact identities under the shared `watch.lock`.
`apply` rechecks each original identity under the same lock and holds it through
Compose cutover, healthy/`restarts=0`, post-start `mode=move` poll, mounted-config
evidence, and final identity/health reinspection. The grant alone never permits
new images to the supervisor; a successful `apply` appends one consume event per
mailbox, after which **only** the new image is valid for that mailbox. Duplicate
applies and overlapping grants before exhaustion are refused. All records are
appended, `fsync`-ed, hash-chained, and replay-validated without modifying
settings, `RED`, configs, or watermarks.

An interrupted cutover before consumption remains red (legacy expectation) rather
than silently permitting the transition. Preserve evidence and use supervisor
rollback or explicit operator reconciliation — never edit the journal manually.
The journal authorizes images only; mail safety invariants (`COPY` == `MOVE`,
ownership checks) and the independent silence watchdog remain active. Rolling
uniformity stays red until every managed application unit runs the new release image.

## Optional Release Overlays

[`deploy/release-overlays.json`](../deploy/release-overlays.json) is the single
activation policy for the attested operator release route (currently
`{"attachments": true}`). Set `"attachments": false` explicitly for an
extraction-disabled release; missing, unknown, or non-boolean policy values fail
closed rather than falling back implicitly to base-only. This policy does not
change the safety supervisor's deliberate base-only rollback, and the operator CLI
refuses to reactivate extraction automatically on a daemon whose runtime opt-in
was removed by a safety rollback.

Release previews record `compose.attachments`, ordered `compose.files`, and
SHA-256 digests of the selected Compose files plus activation policy. `authorize`
and `apply` refuse policy or file drift and reject historical plans lacking this
selection while keeping older journal entries replayable. Before cutover, the
merged Compose config must contain the shared `attachment-extractor` with its
sandbox boundaries and each daemon's opt-in env var plus read-only channel mount.
An active but absent/unhealthy extractor fails closed rather than starting an
unverified service; the shared extractor is not recreated by daemon cutovers
(`--no-deps`).

After cutover, verification checks daemon opt-in, the read-only `tmpfs` volume
shared with the healthy extractor, and final daemon identity/health, recording
runtime overlay evidence in the consume proof. Disabled releases report
`attachments=false` with no attachment overlay and reject leftover runtime opt-in
or channel mounts.

Any cutover or verification failure immediately recreates the previous immutable
image and previous extraction setting under the same watch lock. The previous
resolved Compose config is held in memory and written only to a temporary `0600`
file for rollback (automatically removed and never printed because it includes
resolved env-file secrets). Rollback itself verifies health, polling, and feature
state; a rollback failure stays loud, and no consume event is appended for a
rejected cutover. Abrupt process or host termination still relies on the
independent supervisor.

## Verification Tests

```bash
python3 -m unittest \
  tests/test_integrity.py \
  tests/test_integrity_release.py \
  tests/test_release_auth.py \
  tests/test_release_overlays.py \
  tests/test_release_train.py \
  tests/test_healthcheck.py \
  tests/test_ops.py \
  tests/test_deploy_watch.py
```
