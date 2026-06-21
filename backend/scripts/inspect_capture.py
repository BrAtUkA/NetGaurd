"""
Deep-inspect a collected CSV from collect_benign.py.

Checks for:
  - File integrity (any half-written final row)
  - Row count + time span
  - Identity columns sane
  - Source/dest IP distribution
  - Per-feature NaN rate
  - Categorize NaN columns by the FEATURE_MAP coverage status (so we
    know which NaNs are EXPECTED (NFStream can't compute them) vs
    UNEXPECTED (a real problem with capture)).
  - Per-protocol breakdown
  - Quick sanity: total bytes/packets vs flow count
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

import pandas as pd
import numpy as np


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", help="Path to a collect_benign.py CSV")
    args = ap.parse_args()

    path = Path(args.csv)
    print(f"\n========== FILE ==========")
    print(f"  path:    {path}")
    print(f"  size:    {path.stat().st_size / (1024*1024):.2f} MB")

    # Load
    df = pd.read_csv(path, low_memory=False)
    print(f"  rows:    {len(df):,}")
    print(f"  cols:    {len(df.columns)}")

    print(f"\n========== FILE INTEGRITY ==========")
    # Check that the last row has all 85 expected columns filled in __id columns
    # If the script was killed mid-row, the last row may have NaN identity
    if "__src_ip" in df.columns:
        last_src_nan = pd.isna(df["__src_ip"].iloc[-1])
        if last_src_nan:
            print(f"  WARN: last row has NaN __src_ip — likely truncated. Will discard.")
            df = df.iloc[:-1].copy()
            print(f"  rows after discard: {len(df):,}")
        else:
            print(f"  OK: last row intact ({df['__src_ip'].iloc[-1]})")

    # Time span
    if "__timestamp_ms" in df.columns:
        ts = df["__timestamp_ms"].dropna().astype("int64")
        start = pd.to_datetime(ts.min(), unit="ms")
        end = pd.to_datetime(ts.max(), unit="ms")
        span_s = (ts.max() - ts.min()) / 1000
        print(f"\n========== TIME SPAN ==========")
        print(f"  first flow:   {start}")
        print(f"  last flow:    {end}")
        print(f"  span:         {span_s/3600:.2f} hours ({span_s/60:.0f} minutes)")
        print(f"  avg fps:      {len(df) / max(1, span_s):.1f}")

    # Identity stats
    print(f"\n========== TRAFFIC DISTRIBUTION ==========")
    print(f"  unique src_ips: {df['__src_ip'].nunique():,}")
    print(f"  unique dst_ips: {df['__dst_ip'].nunique():,}")
    print(f"  protocols:")
    for proto, n in df["__protocol_name"].value_counts().head(10).items():
        print(f"    {proto:<10} {n:>8,}  ({100*n/len(df):.1f}%)")

    # Direction (internal/external)
    from app.processing.flow_context import _is_rfc1918
    df["__src_internal"] = df["__src_ip"].apply(_is_rfc1918)
    df["__dst_internal"] = df["__dst_ip"].apply(_is_rfc1918)
    n_outbound = ((df["__src_internal"]) & (~df["__dst_internal"])).sum()
    n_inbound = ((~df["__src_internal"]) & (df["__dst_internal"])).sum()
    n_int2int = ((df["__src_internal"]) & (df["__dst_internal"])).sum()
    n_ext2ext = ((~df["__src_internal"]) & (~df["__dst_internal"])).sum()
    print(f"\n  direction breakdown:")
    print(f"    outbound (internal -> external):  {n_outbound:>8,}  ({100*n_outbound/len(df):.1f}%)")
    print(f"    inbound  (external -> internal):  {n_inbound:>8,}  ({100*n_inbound/len(df):.1f}%)")
    print(f"    internal <-> internal:            {n_int2int:>8,}  ({100*n_int2int/len(df):.1f}%)")
    print(f"    external <-> external:            {n_ext2ext:>8,}  ({100*n_ext2ext/len(df):.1f}%)")

    print(f"\n  top 5 src IPs:")
    for ip, n in df["__src_ip"].value_counts().head(5).items():
        print(f"    {ip:<20} {n:>8,}")
    print(f"  top 5 dst IPs:")
    for ip, n in df["__dst_ip"].value_counts().head(5).items():
        print(f"    {ip:<20} {n:>8,}")

    # Flow size sanity
    print(f"\n========== FLOW SIZE SANITY ==========")
    for col in ["__total_packets", "__total_bytes", "__duration_ms"]:
        if col in df.columns:
            s = df[col].astype("float64")
            print(f"  {col:<22} median={s.median():>10,.0f}  mean={s.mean():>10,.0f}  max={s.max():>12,.0f}")

    # NaN per feature column
    print(f"\n========== FEATURE NaN AUDIT ==========")
    id_cols = {c for c in df.columns if c.startswith("__")}
    feature_cols = [c for c in df.columns if c not in id_cols]
    print(f"  identity cols: {len(id_cols)}, feature cols: {len(feature_cols)}")

    # Categorize each feature by its coverage status in FEATURE_MAP
    from app.capture.flow_adapter import FEATURE_MAP, Coverage
    coverage_buckets = {
        Coverage.DIRECT: [],
        Coverage.COMPUTED: [],
        Coverage.APPROXIMATED: [],
        Coverage.PLUGIN: [],
        Coverage.UNAVAILABLE: [],
        "not_in_map": [],
    }
    for c in feature_cols:
        spec = FEATURE_MAP.get(c)
        if spec is None:
            coverage_buckets["not_in_map"].append(c)
        else:
            _extractor, meta = spec
            coverage_buckets[meta.coverage].append(c)

    print()
    for cov, cols in coverage_buckets.items():
        if not cols:
            continue
        nan_rates = []
        for c in cols:
            if c not in df.columns:
                continue
            n_nan = df[c].isna().sum()
            nan_rates.append(100 * n_nan / len(df))
        if nan_rates:
            avg = sum(nan_rates) / len(nan_rates)
            print(f"  Coverage='{cov}'  ({len(cols)} features)  avg NaN rate: {avg:.1f}%")
            for c, rate in zip(cols, nan_rates):
                marker = ""
                if cov in (Coverage.DIRECT, Coverage.COMPUTED) and rate > 5:
                    marker = "  <-- HIGH NaN (unexpected for this coverage)"
                if cov in (Coverage.UNAVAILABLE,):
                    marker = "  (expected — NFStream can't compute)"
                print(f"    {c:<35} NaN={rate:>5.1f}%{marker}")

    # All-NaN feature columns
    all_nan = [c for c in feature_cols if df[c].isna().all()]
    any_nan = [c for c in feature_cols if df[c].isna().any() and not df[c].isna().all()]
    no_nan = [c for c in feature_cols if not df[c].isna().any()]
    print(f"\n  FEATURE NaN SUMMARY:")
    print(f"    fully populated (0% NaN):  {len(no_nan):>3}")
    print(f"    partially NaN:             {len(any_nan):>3}")
    print(f"    100% NaN (all rows):       {len(all_nan):>3}")
    if all_nan:
        print(f"    fully-NaN columns: {all_nan}")

    # Per-flow basic-shape — sanity that NFStream is computing things
    print(f"\n========== SANITY: a random row ==========")
    sample = df.sample(1).iloc[0]
    for k in ["__src_ip", "__dst_ip", "__src_port", "__dst_port", "__protocol_name",
              "__total_packets", "__total_bytes", "__duration_ms",
              "Flow Duration", "Total Fwd Packets", "Flow Bytes/s", "Flow Packets/s",
              "Average Packet Size", "Fwd Packets/s", "Fwd Packet Length Max"]:
        if k in df.columns:
            v = sample[k]
            print(f"    {k:<28} {v}")


if __name__ == "__main__":
    main()
