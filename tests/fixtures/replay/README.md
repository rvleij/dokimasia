# Replay Snapshots (Measured Regression Inputs)

`tests/test_gap_replay.py` compares two **frozen** baseline/post-fix snapshots covering 40 synthetic replay comparisons measured by `scripts/replay_gap_suite.py` (`40 comparisons; raised=2, lowered=0`), bundled here so offline regression tests run without external log directories.

| File | Snapshot Role | SHA-256 |
|---|---|---|
| `replay-old.json` | Pre-fix baseline snapshot | `7ac8ddab74bb0c402804165cf9cc76203406e3779e3af85a14b4fc9bc3d08095` |
| `replay-new.json` | Post-fix verified snapshot | `6d5052c69ff1ed3e5fb27c2922f24c512c3a17d4c7c7416c1e950bbf1acb8340` |

Override this fixture directory with `DOKIMASIA_REPLAY_DIR`. When both files are absent, the test skips cleanly rather than silently passing without comparing them.
