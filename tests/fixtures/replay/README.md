# Replay snapshots (measured inputs, not produced by this test)

`tests/test_gap_replay.py` compares two **frozen** snapshots of the same 40 replay
comparisons — one from the pre-fix source tree, one from the fixed tree. They are
measured output of `scripts/replay_gap_suite.py`, kept here so the gate can run
without an external `../logs` directory.

| File here | Source artifact (task `t_4fb548b8`, 2026-11-16) | sha256 |
|---|---|---|
| `replay-old.json` | `.gap-t_4fb548b8/logs/replay-old-final.json` | `7ac8ddab74bb0c402804165cf9cc76203406e3779e3af85a14b4fc9bc3d08095` |
| `replay-new.json` | `.gap-t_4fb548b8/logs/replay-new-final.json` | `6d5052c69ff1ed3e5fb27c2922f24c512c3a17d4c7c7416c1e950bbf1acb8340` |

Provenance: `docs/gap-remediation-acceptance.md` — "40 vergelijkingen; raised=2,
lowered=0". The `-final` re-run has the same input hashes as the first run.

Override the directory with `DOKIMASIA_REPLAY_DIR`. When the two files are absent the
test **skips** with a reason naming the missing paths; it never reports green without
having compared them.
