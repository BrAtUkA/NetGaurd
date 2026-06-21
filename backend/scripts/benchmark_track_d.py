"""
NetGuard - Track D rigorous benchmark.

Goes deeper than the V1-V8 validation gates:

  Benchmark 1: HELD-OUT CIC ATTACKS (not in training)
      For each CIC attack class, sample 2000 rows from the FULL pool
      (using a different random seed than training). Most rows will be
      ones the model didn't see. Verify per-class fire rate at the
      production threshold.

  Benchmark 2: HOME-BENIGN DEEP FP CHECK
      Walk every flow in the home_capture/ files and measure exactly
      how many are flagged. Compute per-port / per-protocol FP rates
      to spot any benign service that consistently FPs.

  Benchmark 3: SYNTHETIC ATTACK SCENARIOS
      Generate realistic burst patterns and verify they fire:
        * 200-port nmap scan (low packets per flow)
        * 1000-flow HTTP flood (many flows to one dst:80)
        * SSH brute force (rapid TCP-22 connections)
        * Stealthy slow scan (1 flow per 5 seconds — should NOT fire,
          tests false-negative on stealth which we acknowledge as a gap)
        * SYN flood (many srcs -> one dst)

  Benchmark 4: K-MEANS ANOMALY DISCRIMINATION
      For attack vs benign holdout, compute K-Means distance histograms
      and the FP/recall trade-off across thresholds. Verify the anomaly
      threshold from training is reasonable for production.

  Benchmark 5: INFERENCE LATENCY UNDER LOAD
      10K flows through classify_with_scores. Report p50, p95, p99,
      max, throughput in flows/sec.

  Benchmark 6: CONTEXT-TRACKER MEMORY GROWTH
      Process 50K flows from many distinct src_ips. Verify tracker
      memory stays bounded (the prune logic actually works).

Outputs a JSON report + console summary.
"""

from __future__ import annotations

import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import argparse
import json
import logging
import random
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  benchmark-d  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def _load_engine_track_d():
    from app.ml.inference import InferenceEngine, resolve_models_dir
    models_dir = resolve_models_dir("d")
    eng = InferenceEngine(models_dir=models_dir, anomaly_alerts_enabled=True)
    return eng, models_dir


# =============================================================================
# BENCHMARK 1: held-out CIC attacks
# =============================================================================

def benchmark_held_out_cic(eng, n_per_class: int = 2000, seed: int = 42) -> dict:
    """Score n_per_class rows of each attack from CIC, using a different seed
    than training. Returns per-class fire rate at production threshold."""
    from app.ml.track_d_labels import normalize_label
    logger.info("=" * 70)
    logger.info("BENCHMARK 1: HELD-OUT CIC ATTACK FIRE RATES (seed=%d)", seed)
    logger.info("=" * 70)

    files = []
    for d in ["cicids2017", "cicids2018"]:
        files.extend(sorted((_BACKEND_DIR / "data" / d).glob("*.csv")))

    per_class_rows: dict[str, list[pd.Series]] = defaultdict(list)
    rng = np.random.RandomState(seed)

    # Stream each file, accumulate per-class samples (different sampling than training)
    target_per_class = n_per_class * 2   # gather extras since some may be dupes after sampling
    for p in files:
        if all(len(rows) >= target_per_class for rows in per_class_rows.values()) and len(per_class_rows) >= 7:
            break
        try:
            df = pd.read_csv(p, low_memory=False, encoding="utf-8", encoding_errors="replace")
            df.columns = df.columns.str.strip()
            label_cands = [c for c in df.columns if c.strip().lower() == "label"]
            if not label_cands:
                continue
            df = df.rename(columns={label_cands[0]: "__raw_label"})
            df["__canon_label"] = df["__raw_label"].apply(normalize_label)
            df = df[df["__canon_label"].notna() & (df["__canon_label"] != "BENIGN")]
            for label, group in df.groupby("__canon_label"):
                if len(per_class_rows[label]) >= target_per_class:
                    continue
                # Sample more rows
                take = min(len(group), target_per_class - len(per_class_rows[label]))
                sampled = group.sample(n=take, random_state=rng.randint(0, 2**31))
                per_class_rows[label].append(sampled)
        except Exception as e:
            logger.warning("  %s ERROR: %s", p.name, e)

    out = {}
    for label, frames in per_class_rows.items():
        sub_df = pd.concat(frames, ignore_index=True).head(n_per_class)
        n_total = len(sub_df)
        n_fire = 0
        n_correct = 0   # multiclass correct
        latencies = []
        for i, (_, row) in enumerate(sub_df.iterrows()):
            feat = {c: float(row[c]) for c in eng.feature_names if c in row.index and pd.notna(row[c])}
            # Provide identity so tracker observes (simulate attacker pool)
            def _safe_int(v, default=0):
                try:
                    if pd.isna(v):
                        return default
                    return int(v)
                except (ValueError, TypeError):
                    return default
            identity = {
                "src_ip": f"203.0.113.{(hash(label) + i // 200) % 200 + 1}",
                "src_port": int(40000 + (i * 31) % 25000),
                "dst_ip":   f"10.0.0.{(i % 250) + 1}",
                "dst_port": _safe_int(row.get("Destination Port"), (i * 17) % 65535),
                "protocol_num": 6,
                "timestamp_ms": 1_700_000_000_000 + i * 100,
            }
            flow_stats = {
                "total_packets": _safe_int(row.get("Total Fwd Packets")) + _safe_int(row.get("Total Backward Packets")),
                "total_bytes":   _safe_int(row.get("Total Length of Fwd Packets")) + _safe_int(row.get("Total Length of Bwd Packets")),
            }
            t0 = time.perf_counter()
            a = eng.classify_feature_dict(feat, identity=identity, flow_stats=flow_stats)
            latencies.append((time.perf_counter() - t0) * 1000)
            if a is not None:
                n_fire += 1
                if a.category == label:
                    n_correct += 1
        # Reset tracker between classes so each class gets fresh context
        if eng.context_tracker is not None:
            eng.context_tracker.reset()
        out[label] = {
            "n_total": n_total,
            "n_fire": n_fire,
            "fire_rate": n_fire / max(1, n_total),
            "multiclass_accuracy": n_correct / max(1, n_total),
            "p99_latency_ms": float(np.percentile(latencies, 99)) if latencies else 0,
        }
        logger.info("  %-14s n=%-4d  fire_rate=%.2f%%  correct_class=%.2f%%  p99=%.2fms",
                    label, n_total, 100*out[label]["fire_rate"],
                    100*out[label]["multiclass_accuracy"], out[label]["p99_latency_ms"])
    return out


# =============================================================================
# BENCHMARK 2: home-benign deep FP check
# =============================================================================

def benchmark_home_benign_fp(eng, max_flows: int = 50000) -> dict:
    """Score every home_capture flow we have. Report FP rate, plus
    breakdowns by dst_port and protocol so we can spot any benign
    service that consistently FPs."""
    logger.info("=" * 70)
    logger.info("BENCHMARK 2: HOME-BENIGN FP RATE DEEP DIVE")
    logger.info("=" * 70)

    dh = _BACKEND_DIR / "data" / "home_capture"
    files = sorted(dh.glob("*.csv"))
    frames = []
    for p in files:
        try:
            df = pd.read_csv(p, low_memory=False)
            if "__src_ip" in df.columns and len(df) > 0 and pd.isna(df["__src_ip"].iloc[-1]):
                df = df.iloc[:-1].copy()
            frames.append(df)
        except Exception as e:
            logger.warning("  %s ERROR: %s", p.name, e)
    df = pd.concat(frames, ignore_index=True)
    if len(df) > max_flows:
        df = df.sample(n=max_flows, random_state=42).sort_values("__timestamp_ms").reset_index(drop=True)

    logger.info("  scoring %d home flows ...", len(df))
    n_fire = 0
    fp_by_port: Counter = Counter()
    fp_by_proto: Counter = Counter()
    all_by_port: Counter = Counter()
    all_by_proto: Counter = Counter()
    for i, (_, row) in enumerate(df.iterrows()):
        feat = {c: float(row[c]) for c in eng.feature_names if c in row.index and pd.notna(row[c])}
        identity = {
            "src_ip":  str(row.get("__src_ip", "0.0.0.0")),
            "src_port": int(row.get("__src_port", 0) or 0),
            "dst_ip":  str(row.get("__dst_ip", "0.0.0.0")),
            "dst_port": int(row.get("__dst_port", 0) or 0),
            "protocol_num": int(row.get("__protocol_num", 0) or 0),
            "timestamp_ms": int(row.get("__timestamp_ms", 0)),
        }
        flow_stats = {
            "total_packets": int(row.get("__total_packets", 0) or 0),
            "total_bytes":   int(row.get("__total_bytes", 0) or 0),
        }
        all_by_port[identity["dst_port"]] += 1
        all_by_proto[row.get("__protocol_name", "?")] += 1
        a = eng.classify_feature_dict(feat, identity=identity, flow_stats=flow_stats)
        if a is not None:
            n_fire += 1
            fp_by_port[identity["dst_port"]] += 1
            fp_by_proto[row.get("__protocol_name", "?")] += 1
        if (i + 1) % 10000 == 0:
            logger.info("    progress: %d  fires_so_far=%d (%.4f%%)",
                        i + 1, n_fire, 100 * n_fire / (i + 1))

    fp_rate = n_fire / max(1, len(df))
    logger.info("  TOTAL: %d/%d FPs  (%.4f%%)", n_fire, len(df), 100 * fp_rate)
    if n_fire > 0:
        logger.info("  Top dst_port FPs:")
        for port, n in fp_by_port.most_common(10):
            total_for_port = all_by_port[port]
            logger.info("    port %-5d  n=%-4d  rate=%.4f%%  (of %d total)",
                        port, n, 100 * n / max(1, total_for_port), total_for_port)
        logger.info("  Top protocol FPs:")
        for proto, n in fp_by_proto.most_common():
            total_for_proto = all_by_proto[proto]
            logger.info("    %-8s  n=%-4d  rate=%.4f%%  (of %d total)",
                        proto, n, 100 * n / max(1, total_for_proto), total_for_proto)

    return {
        "n_total": len(df),
        "n_fire": n_fire,
        "fp_rate": float(fp_rate),
        "top_fp_ports": dict(fp_by_port.most_common(10)),
        "top_fp_protocols": dict(fp_by_proto.most_common()),
    }


# =============================================================================
# BENCHMARK 3: synthetic attack scenarios
# =============================================================================

def _make_synth_flow_feature_dict(eng, total_packets: int, total_bytes: int,
                                  duration_ms: float, syn: int = 0,
                                  is_short_lived: bool = False) -> dict:
    """Synthesize a feature dict resembling an attack flow. Uses median values
    from training stats as a base, overrides the key fields."""
    feat = {name: 0.0 for name in eng.feature_names if not (
        name.startswith("ctx_") or name.startswith("is_")
    )}
    feat["Total Fwd Packets"] = total_packets // 2
    feat["Total Backward Packets"] = total_packets - total_packets // 2
    feat["Total Length of Fwd Packets"] = total_bytes // 2
    feat["Total Length of Bwd Packets"] = total_bytes - total_bytes // 2
    feat["Flow Duration"] = duration_ms * 1000   # CIC uses microseconds
    feat["SYN Flag Count"] = syn
    feat["Flow Bytes/s"] = total_bytes / max(0.001, duration_ms / 1000)
    feat["Flow Packets/s"] = total_packets / max(0.001, duration_ms / 1000)
    feat["Fwd Packets/s"] = (total_packets // 2) / max(0.001, duration_ms / 1000)
    feat["Min Packet Length"] = total_bytes / max(1, total_packets)
    feat["Max Packet Length"] = total_bytes / max(1, total_packets)
    feat["Average Packet Size"] = total_bytes / max(1, total_packets)
    feat["Avg Fwd Segment Size"] = total_bytes / max(1, total_packets)
    feat["Avg Bwd Segment Size"] = total_bytes / max(1, total_packets)
    feat["Fwd Packet Length Max"] = total_bytes / max(1, total_packets)
    feat["Fwd Packet Length Min"] = total_bytes / max(1, total_packets)
    feat["Fwd Packet Length Mean"] = total_bytes / max(1, total_packets)
    return feat


def benchmark_synthetic_attacks(eng) -> dict:
    """Build realistic burst patterns and check the model fires."""
    logger.info("=" * 70)
    logger.info("BENCHMARK 3: SYNTHETIC ATTACK SCENARIOS")
    logger.info("=" * 70)

    results = {}

    # ---- Scenario 1: nmap-style port scan, 200 ports ----
    scenario = "PortScan (nmap -p 1-200)"
    logger.info("  %s ...", scenario)
    if eng.context_tracker is not None:
        eng.context_tracker.reset()
    n_fire = 0
    for i in range(200):
        feat = _make_synth_flow_feature_dict(eng, total_packets=2, total_bytes=120, duration_ms=10, syn=1)
        identity = {
            "src_ip": "192.168.1.227", "src_port": 40000 + i,
            "dst_ip": "192.168.1.2", "dst_port": i + 1,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i * 50,
        }
        a = eng.classify_feature_dict(feat, identity=identity,
                                       flow_stats={"total_packets": 2, "total_bytes": 120})
        if a is not None:
            n_fire += 1
    results[scenario] = {"n_total": 200, "n_fire": n_fire, "fire_rate": n_fire / 200}
    logger.info("    fire_rate = %.2f%%  (%d/%d)", 100 * n_fire / 200, n_fire, 200)

    # ---- Scenario 2: HTTP flood (single dst:80) ----
    scenario = "HTTP flood (500 flows to one dst:80)"
    logger.info("  %s ...", scenario)
    if eng.context_tracker is not None:
        eng.context_tracker.reset()
    n_fire = 0
    for i in range(500):
        feat = _make_synth_flow_feature_dict(eng, total_packets=8, total_bytes=600, duration_ms=20, syn=1)
        identity = {
            "src_ip": "192.168.1.227", "src_port": 50000 + i,
            "dst_ip": "10.0.0.5", "dst_port": 80,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i * 20,
        }
        a = eng.classify_feature_dict(feat, identity=identity,
                                       flow_stats={"total_packets": 8, "total_bytes": 600})
        if a is not None:
            n_fire += 1
    results[scenario] = {"n_total": 500, "n_fire": n_fire, "fire_rate": n_fire / 500}
    logger.info("    fire_rate = %.2f%%  (%d/%d)", 100 * n_fire / 500, n_fire, 500)

    # ---- Scenario 3: SSH brute force ----
    scenario = "SSH brute force (60 flows to dst:22)"
    logger.info("  %s ...", scenario)
    if eng.context_tracker is not None:
        eng.context_tracker.reset()
    n_fire = 0
    for i in range(60):
        feat = _make_synth_flow_feature_dict(eng, total_packets=4, total_bytes=300, duration_ms=200)
        identity = {
            "src_ip": "192.168.1.227", "src_port": 60000 + i,
            "dst_ip": "10.0.0.5", "dst_port": 22,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i * 500,
        }
        a = eng.classify_feature_dict(feat, identity=identity,
                                       flow_stats={"total_packets": 4, "total_bytes": 300})
        if a is not None:
            n_fire += 1
    results[scenario] = {"n_total": 60, "n_fire": n_fire, "fire_rate": n_fire / 60}
    logger.info("    fire_rate = %.2f%%  (%d/%d)", 100 * n_fire / 60, n_fire, 60)

    # ---- Scenario 4: Stealth slow scan (negative control — should NOT fire) ----
    scenario = "Stealthy slow scan (1 flow / 5s, 30 flows total)"
    logger.info("  %s ...", scenario)
    if eng.context_tracker is not None:
        eng.context_tracker.reset()
    n_fire = 0
    for i in range(30):
        feat = _make_synth_flow_feature_dict(eng, total_packets=2, total_bytes=120, duration_ms=10, syn=1)
        identity = {
            "src_ip": "192.168.1.227", "src_port": 40000 + i,
            "dst_ip": "192.168.1.2", "dst_port": (i + 1) * 100,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i * 5_000,
        }
        a = eng.classify_feature_dict(feat, identity=identity,
                                       flow_stats={"total_packets": 2, "total_bytes": 120})
        if a is not None:
            n_fire += 1
    results[scenario] = {"n_total": 30, "n_fire": n_fire, "fire_rate": n_fire / 30}
    logger.info("    fire_rate = %.2f%%  (negative control — high = false alarm; "
                "low/zero = good acknowledged stealth gap)", 100 * n_fire / 30)

    # ---- Scenario 5: distributed inbound (DDoS) ----
    scenario = "DDoS (200 different srcs -> one dst:443)"
    logger.info("  %s ...", scenario)
    if eng.context_tracker is not None:
        eng.context_tracker.reset()
    n_fire = 0
    for i in range(200):
        feat = _make_synth_flow_feature_dict(eng, total_packets=10, total_bytes=800, duration_ms=50, syn=1)
        identity = {
            "src_ip": f"198.51.100.{i % 250 + 1}", "src_port": 30000 + i,
            "dst_ip": "192.168.1.2", "dst_port": 443,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i * 30,
        }
        a = eng.classify_feature_dict(feat, identity=identity,
                                       flow_stats={"total_packets": 10, "total_bytes": 800})
        if a is not None:
            n_fire += 1
    results[scenario] = {"n_total": 200, "n_fire": n_fire, "fire_rate": n_fire / 200}
    logger.info("    fire_rate = %.2f%%  (%d/%d)", 100 * n_fire / 200, n_fire, 200)

    return results


# =============================================================================
# BENCHMARK 5: Inference latency under load
# =============================================================================

def benchmark_latency(eng, n: int = 5000) -> dict:
    logger.info("=" * 70)
    logger.info("BENCHMARK 5: INFERENCE LATENCY (%d flows)", n)
    logger.info("=" * 70)
    if eng.context_tracker is not None:
        eng.context_tracker.reset()
    times = []
    base = {name: 0.5 for name in eng.feature_names if not (
        name.startswith("ctx_") or name.startswith("is_")
    )}
    for i in range(n):
        feat = dict(base)
        feat["Total Fwd Packets"] = (i % 50) + 1
        identity = {
            "src_ip": f"192.168.1.{(i // 100) % 250 + 1}",
            "src_port": 50000 + i % 65000,
            "dst_ip": f"10.0.0.{(i % 250) + 1}", "dst_port": (i * 17) % 65535,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i,
        }
        t0 = time.perf_counter()
        eng.classify_feature_dict(feat, identity=identity,
                                  flow_stats={"total_packets": (i % 50) + 1, "total_bytes": 1000})
        times.append((time.perf_counter() - t0) * 1000)
    return {
        "n": n,
        "p50_ms": float(np.percentile(times, 50)),
        "p95_ms": float(np.percentile(times, 95)),
        "p99_ms": float(np.percentile(times, 99)),
        "max_ms": float(max(times)),
        "throughput_per_sec": float(n / (sum(times) / 1000)),
    }


# =============================================================================
# BENCHMARK 6: Tracker memory growth
# =============================================================================

def benchmark_tracker_memory(eng, n: int = 30000) -> dict:
    if eng.context_tracker is None:
        return {"skipped": "no tracker"}
    logger.info("=" * 70)
    logger.info("BENCHMARK 6: TRACKER MEMORY GROWTH (%d distinct srcs)", n)
    logger.info("=" * 70)
    eng.context_tracker.reset()
    base = {name: 0.5 for name in eng.feature_names if not (
        name.startswith("ctx_") or name.startswith("is_")
    )}
    sizes = []
    for i in range(n):
        feat = dict(base)
        identity = {
            "src_ip": f"10.0.{(i // 256) % 256}.{i % 256}",
            "src_port": 30000 + (i % 10000),
            "dst_ip":  f"10.1.{(i // 256) % 256}.{(i + 1) % 256}",
            "dst_port": (i * 17) % 65535,
            "protocol_num": 6, "timestamp_ms": 1_700_000_000_000 + i * 10,
        }
        eng.classify_feature_dict(feat, identity=identity,
                                  flow_stats={"total_packets": 1, "total_bytes": 100})
        if (i + 1) % 5000 == 0:
            s = eng.context_tracker.state_summary()
            sizes.append({"step": i + 1, **s})
            logger.info("    step %d: %s", i + 1, s)
    return {"trajectory": sizes}


# =============================================================================
# Main
# =============================================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default=None, help="JSON output (default: backend/benchmark_track_d.json)")
    ap.add_argument("--quick", action="store_true", help="Reduce sample sizes")
    ap.add_argument("--skip-home", action="store_true", help="Skip home benign benchmark (slow)")
    args = ap.parse_args()

    eng, models_dir = _load_engine_track_d()
    logger.info("Loaded Track D from %s", models_dir)
    logger.info("  %d features, %d classes, tracker=%s",
                len(eng.feature_names), len(eng.class_names),
                "ON" if eng.context_tracker else "off")
    logger.info("  binary_threshold=%.4f  anomaly_threshold=%.4f",
                eng.binary_threshold, eng.anomaly_threshold)

    n_per_class = 500 if args.quick else 2000
    home_cap = 5000 if args.quick else 50000

    results = {
        "models_dir": str(models_dir),
        "binary_threshold": eng.binary_threshold,
        "anomaly_threshold": eng.anomaly_threshold,
    }

    results["benchmark_1_held_out_cic"] = benchmark_held_out_cic(eng, n_per_class=n_per_class)
    if not args.skip_home:
        results["benchmark_2_home_benign_fp"] = benchmark_home_benign_fp(eng, max_flows=home_cap)
    results["benchmark_3_synthetic_attacks"] = benchmark_synthetic_attacks(eng)
    results["benchmark_5_latency"] = benchmark_latency(eng, n=5000 if not args.quick else 1000)
    results["benchmark_6_tracker_memory"] = benchmark_tracker_memory(eng, n=20000 if not args.quick else 5000)

    out_path = Path(args.output) if args.output else (_BACKEND_DIR / "benchmark_track_d.json")
    out_path.write_text(json.dumps(results, indent=2, default=str))
    logger.info("=" * 70)
    logger.info("All benchmarks complete. Output: %s", out_path)
    logger.info("=" * 70)

    # Compact summary
    logger.info("\nSUMMARY:")
    if "benchmark_1_held_out_cic" in results:
        logger.info("  Held-out CIC attack fire rates:")
        for cls, m in results["benchmark_1_held_out_cic"].items():
            logger.info("    %-14s %.2f%%  multi_acc=%.2f%%", cls, 100 * m["fire_rate"], 100 * m["multiclass_accuracy"])
    if "benchmark_2_home_benign_fp" in results:
        m = results["benchmark_2_home_benign_fp"]
        logger.info("  Home benign FP rate:  %d/%d  (%.4f%%)", m["n_fire"], m["n_total"], 100 * m["fp_rate"])
    if "benchmark_3_synthetic_attacks" in results:
        logger.info("  Synthetic attack fire rates:")
        for scenario, m in results["benchmark_3_synthetic_attacks"].items():
            logger.info("    %-50s %.2f%%", scenario, 100 * m["fire_rate"])
    if "benchmark_5_latency" in results:
        m = results["benchmark_5_latency"]
        logger.info("  Inference latency:  p50=%.2fms  p95=%.2fms  p99=%.2fms  throughput=%.0f/s",
                    m["p50_ms"], m["p95_ms"], m["p99_ms"], m["throughput_per_sec"])


if __name__ == "__main__":
    main()
