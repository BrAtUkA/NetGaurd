"""
Inject CICIDS attack rows through the live inference engine so they
appear in the running dashboard as real alerts.

This does NOT clear any data and does NOT touch the live capture. It
simulates an attacker showing up on the wire by feeding pre-extracted
attack flows through the same classify -> alert_store -> change-stream
path that the live capture uses.

Usage (from backend/):
    python scripts/inject_test_alerts.py             # 12 mixed attacks
    python scripts/inject_test_alerts.py --n 30      # more
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

import pandas as pd  # noqa: E402

from app.ml.inference import InferenceEngine  # noqa: E402
from app.db.flow_store import FlowStore, build_flow_doc  # noqa: E402
from app.db.alert_store import AlertStore  # noqa: E402


ATTACK_SOURCES = [
    # (csv path, label-filter, attacker-IP, target-IP, dst-port, proto)
    ("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv", "PortScan",
        "203.0.113.42", "192.168.1.18", 0,   6),
    ("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",     "DDoS",
        "198.51.100.7", "192.168.1.18", 443, 6),
    ("Tuesday-WorkingHours.pcap_ISCX.csv",                   "BruteForce",
        "45.142.18.91", "192.168.1.18", 22,  6),
    ("Wednesday-workingHours.pcap_ISCX.csv",                 "DoS",
        "203.0.113.91", "192.168.1.18", 80,  6),
]


def _build_identity(src_ip: str, dst_ip: str, dst_port: int, proto: int, idx: int):
    return {
        "src_ip": src_ip,
        "src_port": random.randint(40000, 60000),
        "dst_ip":  dst_ip,
        "dst_port": dst_port if dst_port > 0 else random.randint(1, 1024),
        "protocol_num": proto,
        "protocol_name": "TCP" if proto == 6 else str(proto),
        "timestamp_ms": int(time.time() * 1000) - idx * 200,
    }


def _build_flow_stats(row: pd.Series) -> dict:
    return {
        "duration_ms":   float(row.get("Flow Duration", 0)) / 1000.0,
        "total_packets": int(row.get("Total Fwd Packets", 0)) + int(row.get("Total Backward Packets", 0)),
        "total_bytes":   int(row.get("Total Length of Fwd Packets", 0)) + int(row.get("Total Length of Bwd Packets", 0)),
        "fwd_packets":   int(row.get("Total Fwd Packets", 0)),
        "bwd_packets":   int(row.get("Total Backward Packets", 0)),
        "syn_count":     int(row.get("SYN Flag Count", 0)),
        "rst_count":     int(row.get("RST Flag Count", 0)),
        "fin_count":     int(row.get("FIN Flag Count", 0)),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=12,
                        help="number of attack flows to inject (default 12)")
    args = parser.parse_args()

    engine = InferenceEngine.from_default_models()
    flow_store = FlowStore()
    alert_store = AlertStore()

    print(f"engine: binary_threshold={engine.binary_threshold:.3f}, "
          f"anomaly_threshold={engine.anomaly_threshold:.4f}")
    print(f"injecting {args.n} attack flows...\n")

    n_alerts = 0
    n_total = 0
    per_source = max(1, args.n // len(ATTACK_SOURCES))

    for csv_name, label, src_ip, dst_ip, dport, proto in ATTACK_SOURCES:
        path = _BACKEND_DIR / "data" / "cicids2017" / csv_name
        if not path.exists():
            print(f"  ! missing {csv_name}, skipping")
            continue
        df = pd.read_csv(path)
        df.columns = df.columns.str.strip()
        if "Label" not in df.columns:
            print(f"  ! no Label col in {csv_name}, skipping")
            continue
        # Filter to attack rows for this source
        attack_df = df[df["Label"].str.contains(label.replace("BruteForce", "Brute"), case=False, na=False)]
        if attack_df.empty:
            attack_df = df[df["Label"] != "BENIGN"]
        sample = attack_df.sample(n=min(per_source, len(attack_df)), random_state=int(time.time()) % 10_000)

        for _, row in sample.iterrows():
            feat = {c: float(row[c]) for c in engine.feature_names if c in row.index and pd.notna(row[c])}
            identity = _build_identity(src_ip, dst_ip, dport, proto, n_total)
            stats = _build_flow_stats(row)
            alert = engine.classify_feature_dict(feat, identity=identity, flow_stats=stats)
            pred_dict = alert.to_mongo_dict() if alert else None
            flow_store.insert_one(build_flow_doc(identity, stats, pred_dict))
            if alert is not None:
                alert_store.insert_one(alert)
                n_alerts += 1
                print(f"  {label:<10} -> {alert.category:<12} "
                      f"sev={alert.severity:<8} conf={alert.confidence*100:5.1f}% "
                      f"bin={alert.binary_attack_prob*100:5.1f}% "
                      f"signal={alert.decision_signal}")
            else:
                print(f"  {label:<10} -> (no alert; below threshold)")
            n_total += 1

    print(f"\ndone: {n_alerts}/{n_total} flows produced alerts")


if __name__ == "__main__":
    main()
