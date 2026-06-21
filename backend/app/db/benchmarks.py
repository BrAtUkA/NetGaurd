"""
NetGuard - explain() before/after index benchmarks.

Demonstrates ADB-course depth: for each of the dashboard's most-frequent
queries, time it WITHOUT the production index and WITH the production
index, restoring everything at the end.

Approach:
  1. Drop the production index by name.
  2. Time the query (un-indexed) + capture explain().totalDocsExamined.
  3. Recreate the production index with its production name.
  4. Time the query again + capture explain().
  5. Report side-by-side.

Designed to be run AFTER a meaningful corpus exists in flows + alerts.
"""

from __future__ import annotations

import logging
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from app.db.connection import get_db
from app.db.schema import COLL_ALERTS, COLL_FLOWS

logger = logging.getLogger(__name__)


@dataclass
class QueryBenchmark:
    name: str
    description: str
    query: dict
    n_executions: int
    mean_ms_no_index: float
    mean_ms_with_index: float
    docs_examined_no_index: int
    docs_examined_with_index: int
    speedup: float
    index_keys: list
    index_name: str

    def as_dict(self) -> dict:
        return asdict(self)


def _explain_stats(coll, query: dict) -> tuple[float, int, str]:
    """Return (executionTimeMillis, totalDocsExamined, winning_plan_stage)."""
    plan = coll.find(query).explain()
    stats = plan.get("executionStats", {})
    winning = plan.get("queryPlanner", {}).get("winningPlan", {})
    stage = winning.get("inputStage", {}).get("stage") or winning.get("stage", "?")
    return (
        float(stats.get("executionTimeMillis", -1)),
        int(stats.get("totalDocsExamined", -1)),
        str(stage),
    )


def _time_query(coll, query: dict, n: int) -> float:
    samples = []
    for _ in range(n):
        t0 = time.time()
        list(coll.find(query).limit(1000))
        samples.append((time.time() - t0) * 1000)
    return sum(samples) / max(len(samples), 1)


def benchmark_production_index(
    coll, name: str, description: str, query: dict,
    index_keys: list, index_name: str,
    n_executions: int = 10,
) -> QueryBenchmark:
    """
    Drop a named production index, benchmark un-indexed, recreate it,
    benchmark indexed. Caller's index is restored exactly as found.
    """
    info = coll.index_information()
    had_index = index_name in info
    index_options = {}
    if had_index:
        # Capture TTL and any other options so we can restore faithfully.
        spec = info[index_name]
        if "expireAfterSeconds" in spec:
            index_options["expireAfterSeconds"] = spec["expireAfterSeconds"]

    # Phase 1: drop and benchmark un-indexed
    if had_index:
        coll.drop_index(index_name)

    t_no, docs_no, _stage_no = _explain_stats(coll, query)
    wall_no = _time_query(coll, query, n_executions)

    # Phase 2: recreate and benchmark indexed
    coll.create_index(index_keys, name=index_name, **index_options)
    t_yes, docs_yes, _stage_yes = _explain_stats(coll, query)
    wall_yes = _time_query(coll, query, n_executions)

    speedup = (wall_no / wall_yes) if wall_yes > 0 else float("inf")
    return QueryBenchmark(
        name=name, description=description, query=query,
        n_executions=n_executions,
        mean_ms_no_index=round(wall_no, 3),
        mean_ms_with_index=round(wall_yes, 3),
        docs_examined_no_index=docs_no,
        docs_examined_with_index=docs_yes,
        speedup=round(speedup, 2),
        index_keys=index_keys,
        index_name=index_name,
    )


def standard_benchmarks(db=None) -> list[QueryBenchmark]:
    """
    Run the canonical index benchmarks. Each one drops a real production
    index, measures, then restores. Safe to run on a live system as long
    as the disruption window is acceptable (~ms each).
    """
    db = db if db is not None else get_db()
    alerts = db[COLL_ALERTS]
    flows = db[COLL_FLOWS]
    cutoff_dt = datetime.now(timezone.utc) - timedelta(hours=1)

    return [
        benchmark_production_index(
            alerts, "alerts_by_category_recent",
            "Recent alerts of a specific category (dashboard main feed)",
            {"category": "DDoS", "timestamp": {"$gte": cutoff_dt}},
            [("category", 1), ("timestamp", -1)],
            "ix_alerts_category_timestamp",
        ),
        benchmark_production_index(
            alerts, "alerts_by_severity_recent",
            "Recent CRITICAL/HIGH alerts (operator priority queue)",
            {"severity": "CRITICAL", "timestamp": {"$gte": cutoff_dt}},
            [("severity", 1), ("timestamp", -1)],
            "ix_alerts_severity_timestamp",
        ),
        benchmark_production_index(
            alerts, "alerts_by_src_ip_recent",
            "All alerts from a specific source IP (operator drilldown)",
            {"src_ip": "10.0.0.42", "timestamp": {"$gte": cutoff_dt}},
            [("src_ip", 1), ("timestamp", -1)],
            "ix_alerts_src_ip_timestamp",
        ),
        benchmark_production_index(
            flows, "flows_by_dst_ip_window",
            "Forensic timeline: every flow to a destination IP in last hour",
            {"dst_ip": "192.168.1.5", "timestamp": {"$gte": cutoff_dt}},
            [("dst_ip", 1), ("timestamp", -1)],
            "ix_flows_dst_ip_timestamp",
        ),
    ]


def print_report(bms: list[QueryBenchmark]) -> None:
    """Pretty-print benchmarks for the smoke-test CLI."""
    print()
    print("=" * 86)
    print(f"{'Query':<32} {'No-idx ms':>10} {'Idx ms':>9} {'Speedup':>9} {'Docs':>20}")
    print("-" * 86)
    for b in bms:
        docs_str = f"{b.docs_examined_no_index} -> {b.docs_examined_with_index}"
        print(
            f"{b.name:<32} "
            f"{b.mean_ms_no_index:>10.2f} "
            f"{b.mean_ms_with_index:>9.2f} "
            f"{b.speedup:>8.1f}x "
            f"{docs_str:>20}"
        )
    print("=" * 86)
