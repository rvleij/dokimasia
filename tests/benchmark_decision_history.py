"""Opt-in synthetic benchmark. Run via the isolated PostgreSQL runner only.

python3 scripts/test_disposable_pg.py -v tests.benchmark_decision_history

Compare the same deliveries with the instance collection switch off and on.
One sample includes intake and either zero or three additional investigations
of that delivery. Use the real policy, recorder and PostgreSQL writes. Mock
model, extractor and IMAP transports. Exclude queueing, refetch and outbox time.
Report live row bytes, excluding indexes, dead tuples, WAL and page overhead.
"""
from contextlib import closing
import json
from statistics import median, quantiles
from time import perf_counter_ns
import unittest

from dokimasia import classify, investigator, policy, telemetry
from dokimasia.store import Store
from tests.gap_fixtures import config
from tests.instance_fixture import module_hooks
from tests.test_decision_parity import deliver, recording, seed
from tests.test_decisions_pg import DecisionFixture, SOCKET, reset_dokimasia_data
from tests.test_review_telemetry import _final


setUpModule, tearDownModule = module_hooks()
BATCH = 8


def sample(store, uid, reviews):
    start = perf_counter_ns()
    result = deliver(store, uid, "credentials" if reviews else "routine", threaded=False)
    for _ in range(reviews):
        with telemetry.run(store, store.mailbox, 1, uid, kind="investigation",
                           trigger="human", attempt=1):
            review = investigator.run_investigation(
                cfg=config(), facts={}, signals=result["signals"], auth=result["signals"]["auth"],
                verdict_obj=classify.Verdict(verdict="safe", confidence=.96, category="bill",
                                             asks_for={"credentials": True}),
                decision=policy.Decision(action=result["action"], level=1), transport=lambda *_: _final(),
            )
            if review["contract"]["outcome"] != "keep_human":
                raise AssertionError("expected blocked lowering")
    elapsed = (perf_counter_ns() - start) / 1e6
    return elapsed, result["action"]


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class HistoryBenchmark(DecisionFixture, unittest.TestCase):
    def measure(self, reviews):
        samples = {False: [], True: []}
        rows = size = partial = 0
        drops = 0
        # Alternate order to distribute cache warmup and background load.
        for order in ((False, True), (True, False)) * 4:
            for enabled in order:
                with self.admin.cursor() as cur:
                    reset_dokimasia_data(cur)
                with recording(enabled), closing(Store(self.admin.dsn)) as store:
                    seed(store)
                    sample(store, 1, reviews)  # warm up the independent writer connection
                    self.query("TRUNCATE analysis_message CASCADE")
                    before = telemetry.dropped()
                    for uid in range(2, BATCH + 2):
                        elapsed, action = sample(store, uid, reviews)
                        self.assertEqual(action, "flag_only" if reviews else "none")
                        samples[enabled].append(elapsed)
                    drops += telemetry.dropped() - before
                count, incomplete, events, nbytes = self.query("""
                    SELECT count(*), count(*) FILTER (WHERE partial),
                      (SELECT count(*) FROM analysis_event),
                      sum(pg_column_size(r)) + (SELECT sum(pg_column_size(m)) FROM analysis_message m)
                        + (SELECT sum(pg_column_size(e)) FROM analysis_event e)
                    FROM analysis_run r
                """)[0]
                self.assertEqual(count, BATCH * (reviews + 1) if enabled else 0)
                if enabled:
                    rows += events
                    partial += incomplete
                    size += nbytes

        off, on = samples[False], samples[True]
        print(json.dumps(dict(
            reviews=reviews, messages_per_mode=len(on), event_rows=rows, partial_runs=partial,
            drop_counter_delta=drops, bytes_per_message=round(size / len(on)),
            median_off_ms=round(median(off), 3), median_on_ms=round(median(on), 3),
            median_delta_ms=round(median(on) - median(off), 3),
            p95_off_ms=round(quantiles(off, n=100, method="inclusive")[94], 3),
            p95_on_ms=round(quantiles(on, n=100, method="inclusive")[94], 3),
        )))

    def test_collection_cost(self):
        for reviews in (0, 3):
            with self.subTest(reviews=reviews):
                self.measure(reviews)
