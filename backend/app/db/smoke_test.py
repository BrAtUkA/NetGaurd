"""
NetGuard - end-to-end MongoDB smoke test.

Validates the full DB layer in one run:
    1. ping + bootstrap
    2. ingest model_runs from existing models_*/ directories
    3. seed a corpus by running real CICIDS rows through the FlowProcessor
    4. exercise all 8 dashboard aggregations
    5. update the adaptive baseline (will skip if not enough samples)
    6. (optional) run index benchmarks

Run from project root:
    python backend/app/db/smoke_test.py
    python backend/app/db/smoke_test.py --skip-seed   # use existing data
    python backend/app/db/smoke_test.py --benchmarks  # also run index benchmarks
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

# UTF-8 stdout
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

from app.db.connection import ping  # noqa: E402
from app.db.schema import bootstrap, drop_all  # noqa: E402
from app.db.flow_store import FlowStore  # noqa: E402
from app.db.alert_store import AlertStore  # noqa: E402
from app.db.aggregations import DashboardAggregations  # noqa: E402
from app.db.baseline import BaselineStore  # noqa: E402
from app.db.model_registry import ModelRegistry  # noqa: E402
from app.db.benchmarks import standard_benchmarks, print_report  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def _section(title: str) -> None:
    print()
    print("=" * 76)
    print(f" {title}".center(76))
    print("=" * 76)


def _seed_from_csv(n_attack: int = 400, n_benign: int = 600) -> int:
    """Seed the DB by running a mix of attack + benign CICIDS rows through
    the FlowProcessor. Returns total processed flows."""
    import pandas as pd
    from app.ml.inference import InferenceEngine
    from app.processing.flow_processor import FlowProcessor

    engine = InferenceEngine.from_default_models()
    processor = FlowProcessor(engine=engine, baseline_refresh_seconds=999_999)  # disable refresh during seed

    # Build a representative mixed sample
    files = [
        ("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", 100),
        ("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv", 100),
        ("Tuesday-WorkingHours.pcap_ISCX.csv", 100),
        ("Wednesday-workingHours.pcap_ISCX.csv", 100),
    ]
    samples = []
    for fname, take in files:
        path = _BACKEND_DIR / "data" / "cicids2017" / fname
        if not path.exists():
            continue
        df = pd.read_csv(path)
        df.columns = df.columns.str.strip()
        attack = df[df["Label"] != "BENIGN"].sample(min(take, (df["Label"] != "BENIGN").sum()),
                                                    random_state=42)
        benign = df[df["Label"] == "BENIGN"].sample(min(take + 50, (df["Label"] == "BENIGN").sum()),
                                                    random_state=42)
        samples.append(pd.concat([attack, benign]))
    if not samples:
        logger.warning("No CICIDS files found — skipping seed")
        return 0
    test = pd.concat(samples).sample(frac=1.0, random_state=42).reset_index(drop=True)

    # We don't have NFlow-shaped objects here, so use classify_feature_dict
    # via a tiny shim that mimics the flow object enough.
    class _ShimFlow:
        def __init__(self, row, feature_names):
            for c in feature_names:
                if c in row.index and pd.notna(row[c]):
                    setattr(self, c, row[c])
            # Required NFlow-ish identity attrs
            self.src_ip = "10.0.0.42"   # synthetic — CICIDS rows don't carry IPs in our subset
            self.dst_ip = "10.0.0.99"
            self.src_port = int(row.get("Source Port", 12345)) if "Source Port" in row.index else 12345
            self.dst_port = int(row.get("Destination Port", 80))
            self.protocol = 6
            now_ms = int(time.time() * 1000)
            self.bidirectional_last_seen_ms = now_ms
            self.bidirectional_duration_ms = float(row.get("Flow Duration", 0)) / 1000.0  # us → ms
            self.bidirectional_packets = int(row.get("Total Fwd Packets", 0)) + int(row.get("Total Backward Packets", 0))
            self.bidirectional_bytes = int(row.get("Total Length of Fwd Packets", 0)) + int(row.get("Total Length of Bwd Packets", 0))
            self.src2dst_packets = int(row.get("Total Fwd Packets", 0))
            self.dst2src_packets = int(row.get("Total Backward Packets", 0))

    n = 0
    # Build feature dicts and use classify_feature_dict (cleaner than ShimFlow)
    for _, row in test.iterrows():
        feat = {c: float(row[c]) for c in engine.feature_names if c in row.index and pd.notna(row[c])}
        identity = {
            "src_ip": f"10.0.0.{(n % 50) + 10}",  # spread across 50 src IPs
            "src_port": int(row.get("Source Port", 12345)) if "Source Port" in row.index else 12345,
            "dst_ip": f"192.168.1.{(n % 20) + 1}",
            "dst_port": int(row.get("Destination Port", 80)) if "Destination Port" in row.index else 80,
            "protocol_num": 6,
            "protocol_name": "TCP",
            "timestamp_ms": int(time.time() * 1000) - (len(test) - n) * 100,
        }
        flow_stats = {
            "duration_ms": float(row.get("Flow Duration", 0)) / 1000.0,
            "total_packets": int(row.get("Total Fwd Packets", 0)) + int(row.get("Total Backward Packets", 0)),
            "total_bytes": int(row.get("Total Length of Fwd Packets", 0)) + int(row.get("Total Length of Bwd Packets", 0)),
            "fwd_packets": int(row.get("Total Fwd Packets", 0)),
            "bwd_packets": int(row.get("Total Backward Packets", 0)),
            "syn_count": int(row.get("SYN Flag Count", 0)),
            "rst_count": int(row.get("RST Flag Count", 0)),
            "fin_count": int(row.get("FIN Flag Count", 0)),
        }
        alert = engine.classify_feature_dict(feat, identity=identity, flow_stats=flow_stats)
        # Mirror what FlowProcessor.process does, but with our shim identity:
        from app.db.flow_store import build_flow_doc
        pred_dict = (alert.to_mongo_dict() if alert else None)
        processor.flow_store.insert_one(build_flow_doc(identity, flow_stats, pred_dict))
        if alert is not None:
            processor.alert_store.insert_one(alert)
        n += 1
    return n


def main():
    parser = argparse.ArgumentParser(description="NetGuard Mongo smoke test")
    parser.add_argument("--skip-seed", action="store_true",
                        help="Don't reseed the DB; use existing data")
    parser.add_argument("--reset", action="store_true",
                        help="Drop all NetGuard collections before bootstrap")
    parser.add_argument("--benchmarks", action="store_true",
                        help="Run the index benchmarks (only meaningful with seeded data)")
    args = parser.parse_args()

    # ---- 1. Connection ----
    _section("1. Mongo connection")
    info = ping()
    print(f"  version: {info['version']}, db: {info['db_name']}, exists: {info['db_exists']}")

    # ---- 2. Bootstrap ----
    _section("2. Bootstrap collections + indexes")
    if args.reset:
        drop_all()
        print("  Dropped all NetGuard collections (reset mode).")
    summary = bootstrap()
    for c in summary["created_collections"]:
        print(f"  + {c}")
    for c in summary["existing_collections"]:
        print(f"  = {c} (existed)")
    print(f"  + {len(summary['indexes_created'])} indexes")

    # ---- 3. Model registry ingest ----
    _section("3. model_runs registry ingest")
    reg = ModelRegistry()
    res = reg.ingest_default_tracks()
    for track, ok in res.items():
        print(f"  Track {track}: {'ingested' if ok else 'no metadata found'}")
    cmp = reg.comparison_table()
    if cmp:
        print("  Comparison row keys:", list(cmp[0].keys()))
        for row in cmp:
            track = row.get("track", "?")
            xgb_indist = row.get("xgboost_f1_binary_indist", "n/a")
            xgb_2018 = row.get("xgboost_f1_binary_2018", "n/a")
            print(f"    Track {track}: f1_binary indist={xgb_indist}, 2018={xgb_2018}")

    # ---- 4. Seed corpus ----
    if not args.skip_seed:
        _section("4. Seed corpus (real CICIDS rows through FlowProcessor)")
        # Clear first so this is reproducible
        FlowStore().coll.delete_many({})
        AlertStore().coll.delete_many({})
        n = _seed_from_csv()
        print(f"  Processed {n} flows.")
        print(f"  Total flows in DB: {FlowStore().count_recent(3600)}")
        print(f"  Total alerts in DB: {AlertStore().count_recent(3600)}")
    else:
        _section("4. Skipping seed (--skip-seed)")

    # ---- 5. Aggregations ----
    _section("5. Dashboard aggregations (8 pipelines)")
    agg = DashboardAggregations()

    print("\n  [1/8] top_source_ips (300s):")
    for r in agg.top_source_ips(n_seconds=3600, limit=5):
        print(f"      {r['src_ip']:<20} count={r['count']:<5} categories={r['categories']}")

    print("\n  [2/8] category_distribution (1h):")
    for r in agg.category_distribution(n_seconds=3600):
        print(f"      {r['category']:<18} count={r['count']:<5} avg_conf={r['avg_confidence']:.3f}")

    print("\n  [3/8] alert_rate_buckets (60s buckets):")
    rates = agg.alert_rate_buckets(n_seconds=3600, bucket_seconds=60)
    print(f"      {len(rates)} buckets, last bucket: {rates[-1] if rates else None}")

    print("\n  [5/8] anomaly_heatmap distribution:")
    for r in agg.anomaly_heatmap(n_seconds=3600):
        bucket = r.get("_id", "?")
        print(f"      bucket={bucket:<10} count={r['count']:<5} categories={list(r['categories'])[:3]}")

    print("\n  [6/8] port_pressure (top dst+src ports):")
    pp = agg.port_pressure(n_seconds=3600)
    print(f"      top_dst_ports: {pp['top_dst_ports'][:3]}")

    print("\n  [7/8] feedback_summary:")
    fbk = agg.feedback_summary()
    if fbk:
        print(f"      categories tracked: {[r['category'] for r in fbk]}")
    else:
        print("      (no alerts yet to summarise)")

    print("\n  [8/8] confidence_trend (5min buckets):")
    trend = agg.confidence_trend(n_seconds=3600, bucket_seconds=300)
    print(f"      {len(trend)} (category, bucket) data points")

    # ---- 6. Adaptive baseline ----
    _section("6. Adaptive K-Means baseline update")
    bs = BaselineStore()
    snap = bs.update(window_seconds=86400)  # use full TTL window since seeded data is contemporaneous
    if snap.updated:
        print(f"  ✓ Baseline updated: n={snap.n_samples}, "
              f"median={snap.median:.3f}, p95={snap.p95:.3f}, p99={snap.p99:.3f}")
    else:
        print(f"  ⊘ Baseline skipped: {snap.skipped_reason}")

    # ---- 7. Benchmarks ----
    if args.benchmarks:
        _section("7. Index benchmarks (before/after)")
        bms = standard_benchmarks()
        print_report(bms)
    else:
        _section("7. Benchmarks skipped (use --benchmarks to run)")

    print()
    print("=" * 76)
    print(" SMOKE TEST COMPLETE".center(76))
    print("=" * 76)


if __name__ == "__main__":
    main()
