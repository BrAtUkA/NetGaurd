"""
NetGuard - end-to-end system characterization.

Measures:
  1. Inference latency per flow (engine.classify_with_scores)
  2. Behavioral detector tick latency (full 3-rule Mongo aggregation)
  3. Adapter feature-extraction latency
  4. NFStream feature-coverage stats (which features are populated)
  5. Score-distribution histograms on synthetic + real flows
  6. Memory footprint of the loaded engine

Run from backend/:
    python scripts/characterize.py
"""

from __future__ import annotations

import gc
import os
import random
import statistics
import sys
import time
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

import numpy as np
import pandas as pd
import psutil

from app.ml.inference import InferenceEngine
from app.db.flow_store import FlowStore
from app.db.alert_store import AlertStore
from app.processing.behavioral_detector import BehavioralDetector


def _ms(seconds: float) -> str:
    return f"{seconds*1000:.3f} ms"


def _sect(title: str) -> None:
    print()
    print("=" * 72)
    print(f" {title}")
    print("=" * 72)


def measure_inference_latency(engine: InferenceEngine, n: int = 1000) -> dict:
    """Time engine.classify_feature_dict on n synthetic flows."""
    # Build a synthetic NFStream-shape feature dict using zeros + a few
    # realistic values. The values don't matter for latency — only shape.
    base = {name: 0.0 for name in engine.feature_names}
    base["Flow Duration"] = 1000.0
    base["Total Fwd Packets"] = 5
    base["Total Backward Packets"] = 4

    times = []
    for _ in range(n):
        # Tiny perturbation so the cache doesn't help us
        feat = dict(base)
        feat["Total Fwd Packets"] = random.randint(1, 50)
        t0 = time.perf_counter()
        _ = engine.classify_feature_dict(feat)
        times.append(time.perf_counter() - t0)

    return {
        "n": n,
        "mean": statistics.mean(times),
        "median": statistics.median(times),
        "p95": sorted(times)[int(n * 0.95)],
        "p99": sorted(times)[int(n * 0.99)],
        "max": max(times),
    }


def measure_inference_warm_cold(engine: InferenceEngine, n: int = 200) -> dict:
    """First-call vs warm latency — useful for understanding model load time."""
    base = {name: 0.0 for name in engine.feature_names}
    base["Total Fwd Packets"] = 1
    # First few calls
    cold = []
    for _ in range(5):
        t0 = time.perf_counter()
        _ = engine.classify_feature_dict(base)
        cold.append(time.perf_counter() - t0)
    # Warm
    warm = []
    for _ in range(n):
        t0 = time.perf_counter()
        _ = engine.classify_feature_dict(base)
        warm.append(time.perf_counter() - t0)
    return {
        "cold_mean": statistics.mean(cold),
        "warm_mean": statistics.mean(warm),
        "warm_median": statistics.median(warm),
    }


def measure_behavioral_tick(detector: BehavioralDetector, n: int = 8) -> dict:
    """Time the full 3-rule behavioral aggregation against live MongoDB."""
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        _ = detector.tick()
        times.append(time.perf_counter() - t0)
    return {
        "n": n,
        "mean": statistics.mean(times),
        "median": statistics.median(times),
        "min": min(times),
        "max": max(times),
    }


def feature_coverage_summary(engine: InferenceEngine) -> dict:
    """Sample recent flows from Mongo and report which features are populated."""
    fs = FlowStore()
    recent = fs.recent(n_seconds=300, limit=200)
    if not recent:
        return {"flows_sampled": 0, "note": "no recent flows"}

    return {
        "flows_sampled": len(recent),
        "have_inserted_at": sum(1 for f in recent if "inserted_at" in f),
        "categories": pd.Series([f.get("category", "?") for f in recent]).value_counts().to_dict(),
        "n_alerts": sum(1 for f in recent if f.get("is_alert")),
        "binary_max": max(float(f.get("binary_attack_prob", 0)) for f in recent),
        "kmeans_max": max(float(f.get("kmeans_distance", 0)) for f in recent),
        "anomaly_count": sum(1 for f in recent if f.get("is_anomaly")),
    }


def memory_footprint() -> dict:
    """Process memory after engine + stores are loaded."""
    proc = psutil.Process(os.getpid())
    mem = proc.memory_info()
    return {
        "rss_mb": round(mem.rss / (1024 * 1024), 1),
        "vms_mb": round(mem.vms / (1024 * 1024), 1),
    }


def cicids_attack_score_distribution(engine: InferenceEngine) -> dict:
    """Sample 50 attack rows from each CICIDS attack file, score them,
    and report the binary score distribution. This shows what fraction
    of lab-shape attacks the model fires on at the current threshold."""
    files = {
        "PortScan":   "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "DDoS":       "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "BruteForce": "Tuesday-WorkingHours.pcap_ISCX.csv",
        "DoS":        "Wednesday-workingHours.pcap_ISCX.csv",
    }
    out = {}
    for label, fname in files.items():
        path = _BACKEND_DIR / "data" / "cicids2017" / fname
        if not path.exists():
            continue
        df = pd.read_csv(path)
        df.columns = df.columns.str.strip()
        if "Label" not in df.columns:
            continue
        attack = df[df["Label"] != "BENIGN"]
        if attack.empty:
            continue
        sample = attack.sample(n=min(50, len(attack)), random_state=42)
        scores = []
        for _, row in sample.iterrows():
            feat = {c: float(row[c]) for c in engine.feature_names if c in row.index and pd.notna(row[c])}
            _, sc = engine._predict_one(
                engine.adapter.to_feature_vector(feat).reshape(-1),
                {"src_ip": "0.0.0.0", "src_port": 0, "dst_ip": "0.0.0.0", "dst_port": 0,
                 "protocol_num": 6, "timestamp_ms": 0},
                {},
            )
            scores.append(sc["binary_attack_prob"])
        out[label] = {
            "n": len(scores),
            "mean": statistics.mean(scores),
            "p50":  sorted(scores)[len(scores)//2],
            "p95":  sorted(scores)[int(len(scores)*0.95)],
            "above_0.83": sum(1 for s in scores if s >= 0.83),
            "above_0.50": sum(1 for s in scores if s >= 0.50),
        }
    return out


def main():
    print("Loading engine + stores...")
    t0 = time.perf_counter()
    engine = InferenceEngine.from_default_models(
        anomaly_alerts_enabled=True,
        anomaly_threshold=200.0,
    )
    flow_store = FlowStore()
    alert_store = AlertStore()
    detector = BehavioralDetector(alert_store=alert_store, flow_store=flow_store)
    load_time = time.perf_counter() - t0
    print(f"  load time: {load_time*1000:.1f} ms")

    _sect("1. ENGINE INFO")
    print(f"  features:           {len(engine.feature_names)}")
    print(f"  classes:            {len(engine.class_names)}")
    print(f"  binary_threshold:   {engine.binary_threshold:.3f}")
    print(f"  anomaly_threshold:  {engine.anomaly_threshold:.2f}")
    print(f"  anomaly_alerts:     {engine.anomaly_alerts_enabled}")
    print(f"  per_class_threshold:")
    for cls, t in sorted(engine.per_class_threshold.items()):
        print(f"    {cls:<18} {t:.3f}")

    _sect("2. INFERENCE LATENCY (1000 synthetic flows)")
    lat = measure_inference_latency(engine, n=1000)
    print(f"  mean:    {_ms(lat['mean'])}")
    print(f"  median:  {_ms(lat['median'])}")
    print(f"  p95:     {_ms(lat['p95'])}")
    print(f"  p99:     {_ms(lat['p99'])}")
    print(f"  max:     {_ms(lat['max'])}")

    _sect("3. WARM vs COLD")
    wc = measure_inference_warm_cold(engine, n=200)
    print(f"  cold mean (first 5):  {_ms(wc['cold_mean'])}")
    print(f"  warm mean ({200}):      {_ms(wc['warm_mean'])}")
    print(f"  warm median:          {_ms(wc['warm_median'])}")

    _sect("4. BEHAVIORAL DETECTOR TICK LATENCY")
    bt = measure_behavioral_tick(detector, n=8)
    print(f"  3-rule aggregation over last 60s flows:")
    print(f"  mean:    {_ms(bt['mean'])}")
    print(f"  median:  {_ms(bt['median'])}")
    print(f"  min/max: {_ms(bt['min'])} / {_ms(bt['max'])}")

    _sect("5. FEATURE COVERAGE — recent live flows")
    fc = feature_coverage_summary(engine)
    for k, v in fc.items():
        print(f"  {k}: {v}")

    _sect("6. MEMORY FOOTPRINT (this process)")
    mem = memory_footprint()
    for k, v in mem.items():
        print(f"  {k}: {v}")

    _sect("7. CICIDS ATTACK SCORE DISTRIBUTION (engine on training-shape data)")
    print("  Per-attack-class: fraction of rows beating 0.83 threshold")
    cic = cicids_attack_score_distribution(engine)
    for label, stats in cic.items():
        print(f"  {label:<11}  n={stats['n']:<3} "
              f"mean_bin={stats['mean']*100:5.1f}%  p50={stats['p50']*100:5.1f}%  "
              f"p95={stats['p95']*100:5.1f}%  "
              f">=0.83: {stats['above_0.83']}/{stats['n']}  "
              f">=0.50: {stats['above_0.50']}/{stats['n']}")

    print()
    print("=" * 72)
    print(" CHARACTERIZATION COMPLETE")
    print("=" * 72)


if __name__ == "__main__":
    main()
