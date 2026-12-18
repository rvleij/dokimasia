"""Measure frozen fixture decisions from a checkout, without external services."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import sys
import time
from unittest.mock import patch


def measure(root, rounds):
    sys.path.insert(0, str(root))
    os.environ["DOKIMASIA_ATTACHMENT_EXTRACTION"] = "0"
    from scripts.replay_gap_suite import run_benchmark
    from tests._fake_store import Store
    from tests.gap_fixtures import config, run

    fixtures = {f.name: f.read_bytes() for f in sorted((root / "tests/fixtures").glob("*.eml"))}
    if not fixtures or rounds < 2:
        raise ValueError("Need fixtures and at least two measured runs")
    cfg = config()
    expected = None
    cpu_ns = 0
    samples = []
    batches = []
    signals = []
    for i in range(-2, rounds):
        start = time.perf_counter_ns()
        benchmark = run_benchmark()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if not all(c["passed"] for c in benchmark["cases"]):
            raise ValueError("Detection benchmark failed")
        if i >= 0:
            signals.append(elapsed)
        decisions = {}
        batch = []
        for name, raw in fixtures.items():
            db = Store()
            try:
                start = time.perf_counter_ns()
                thread_start = time.thread_time_ns()
                result = run(db, cfg, raw)
                if i >= 0:
                    cpu_ns += time.thread_time_ns() - thread_start
                batch.append((time.perf_counter_ns() - start) / 1e6)
                evidence = result.get("signals", {})
                decisions[name] = dict(input=hashlib.sha256(raw).hexdigest(),
                                       action=result["action"], calls=result["modelcalls"],
                                       imap=result["imap"], floor=evidence.get("floor"),
                                       hard=evidence.get("hard"), hits=evidence.get("hard_hits"))
            finally:
                db.close()
        verdicts = dict(decisions=decisions, benchmark=benchmark)
        if expected is not None and expected != verdicts:
            raise ValueError("Replay results changed between rounds")
        expected = verdicts
        if i >= 0:
            samples.extend(batch)
            batches.append(sum(batch))
    ordered = sorted(samples)
    return dict(results=expected, rounds=rounds, messages=len(samples),
                batch_ms=batches, benchmark_ms=signals, cpu_ms_per_message=cpu_ns / len(samples) / 1e6,
                median_batch_ms=statistics.median(batches),
                median_benchmark_ms=statistics.median(signals),
                messages_per_second=1000 * len(samples) / sum(samples),
                latency_ms={str(p): ordered[math.ceil(p * len(samples) / 100) - 1]
                            for p in (50, 95, 99)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    with patch("socket.socket.connect", side_effect=RuntimeError("offline only")):
        report = measure(args.root.resolve(), args.rounds)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k not in ("results", "batch_ms", "benchmark_ms")}))
    if args.compare and json.loads(args.compare.read_text())["results"] != json.loads(args.output.read_text())["results"]:
        raise SystemExit("Detection, action, model-call or fixture mismatch")
