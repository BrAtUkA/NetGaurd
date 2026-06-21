"""
Deep audit of a collected CSV. Beyond inspect_capture.py, this answers:

  - What device is 192.168.1.228? (port profile, protocol mix, timing)
  - Are there gaps in capture (suggesting NIC/script hiccups)?
  - Any flows that look weird (port 0, src==dst, oversized for a "benign" trace)?
  - What does the IPv6 picture look like?
  - Time-of-day distribution — are flows evenly spaced or bursty?
  - If we ran Track C against this data, would any flow trip the threshold?
    (i.e. is there ANY accidental attack-shape in our benign trace?)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from collections import Counter

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

import pandas as pd
import numpy as np


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--ip", default=None, help="Deep-dive on this IP")
    args = ap.parse_args()

    df = pd.read_csv(args.csv, low_memory=False)
    if "__src_ip" in df.columns and pd.isna(df["__src_ip"].iloc[-1]):
        df = df.iloc[:-1]
    print(f"Loaded {len(df):,} flows")

    # =====================================================================
    # 1. Per-IP deep dive
    # =====================================================================
    if args.ip:
        target = args.ip
    else:
        target = "192.168.1.228"
    print()
    print(f"========== DEEP DIVE: {target} ==========")
    sub = df[(df["__src_ip"] == target) | (df["__dst_ip"] == target)]
    print(f"  total flows: {len(sub):,}")
    if len(sub) == 0:
        print("  (no flows)")
    else:
        as_src = sub[sub["__src_ip"] == target]
        as_dst = sub[sub["__dst_ip"] == target]
        print(f"    as src: {len(as_src):,}    as dst: {len(as_dst):,}")
        # Time range
        ts = sub["__timestamp_ms"].astype("int64")
        print(f"    time:   {pd.to_datetime(ts.min(), unit='ms')} -> {pd.to_datetime(ts.max(), unit='ms')}")
        print(f"    span:   {(ts.max() - ts.min()) / 1000 / 60:.1f} minutes")
        # Protocol mix
        print("    protocol mix:")
        for proto, n in sub["__protocol_name"].value_counts().head(5).items():
            print(f"      {proto:<8} {n:>5,}  ({100*n/len(sub):.1f}%)")
        # Top dst_ports (when as src)
        if len(as_src) > 0:
            print("    top dst_ports when sending OUT (gives away client behavior):")
            for port, n in as_src["__dst_port"].value_counts().head(10).items():
                hint = _port_hint(int(port))
                print(f"      {int(port):>6}  {n:>5,}  {hint}")
        if len(as_dst) > 0:
            print("    top dst_ports when receiving IN (gives away server behavior):")
            for port, n in as_dst["__dst_port"].value_counts().head(10).items():
                hint = _port_hint(int(port))
                print(f"      {int(port):>6}  {n:>5,}  {hint}")
        # Who is it talking to?
        external_dst = as_src[~as_src["__dst_ip"].str.startswith("192.168.", na=False)]
        if len(external_dst) > 0:
            print("    top 8 EXTERNAL dst_ips (when this IP is source):")
            for ip, n in external_dst["__dst_ip"].value_counts().head(8).items():
                print(f"      {ip:<22}  {n:>5,}")

    # =====================================================================
    # 2. Capture gap analysis
    # =====================================================================
    print()
    print("========== CAPTURE GAP ANALYSIS ==========")
    ts = df["__timestamp_ms"].astype("int64").sort_values().reset_index(drop=True)
    # Diffs between consecutive flows (in seconds)
    diffs = ts.diff().dropna() / 1000.0
    print(f"  consecutive-flow gap stats (seconds):")
    print(f"    median: {diffs.median():.2f}    mean: {diffs.mean():.2f}    max: {diffs.max():.0f}")
    big_gaps = diffs[diffs > 60]
    print(f"  gaps > 60s: {len(big_gaps)} occurrences")
    if len(big_gaps) > 0:
        # When did the big gaps happen?
        for i in diffs.index[diffs > 60][:5]:
            t_before = pd.to_datetime(ts.iloc[i-1], unit="ms")
            t_after = pd.to_datetime(ts.iloc[i], unit="ms")
            print(f"    gap of {diffs.iloc[i]:.0f}s between {t_before} and {t_after}")

    # =====================================================================
    # 3. Weird flows
    # =====================================================================
    print()
    print("========== WEIRD/EDGE FLOWS ==========")
    weird_port0 = df[(df["__src_port"] == 0) | (df["__dst_port"] == 0)]
    print(f"  flows with port 0:      {len(weird_port0):>6,}   ({100*len(weird_port0)/len(df):.2f}%)")
    same_ip = df[df["__src_ip"] == df["__dst_ip"]]
    print(f"  src == dst (loopback):  {len(same_ip):>6,}   ({100*len(same_ip)/len(df):.2f}%)")
    tiny = df[df["__total_packets"] == 1]
    print(f"  single-packet flows:    {len(tiny):>6,}   ({100*len(tiny)/len(df):.2f}%)")
    huge = df[df["__total_bytes"] > 100_000_000]   # > 100 MB
    print(f"  > 100 MB flows:         {len(huge):>6,}   ({100*len(huge)/len(df):.2f}%)")
    if len(huge) > 0:
        print("    top 3:")
        for _, r in huge.nlargest(3, "__total_bytes").iterrows():
            print(f"      {r['__src_ip']}:{r['__src_port']} -> {r['__dst_ip']}:{r['__dst_port']}  "
                  f"{r['__total_bytes']/1e6:.0f} MB  {r['__total_packets']} pkts")

    # =====================================================================
    # 4. IPv6 picture
    # =====================================================================
    print()
    print("========== IPv6 ==========")
    is_ipv6 = df["__src_ip"].astype(str).str.contains(":") | df["__dst_ip"].astype(str).str.contains(":")
    print(f"  IPv6 flows: {is_ipv6.sum():,}   ({100*is_ipv6.sum()/len(df):.1f}%)")
    if is_ipv6.sum() > 0:
        print("    top src IPv6:")
        for ip, n in df[is_ipv6]["__src_ip"].value_counts().head(5).items():
            print(f"      {ip}   {n}")

    # =====================================================================
    # 5. Time-of-day distribution
    # =====================================================================
    print()
    print("========== TIME-OF-DAY ==========")
    df_ts = pd.to_datetime(df["__timestamp_ms"].astype("int64"), unit="ms")
    by_hour = df_ts.dt.hour.value_counts().sort_index()
    print(f"  flows per hour-of-day:")
    max_count = by_hour.max()
    for h, n in by_hour.items():
        bar = "█" * int(50 * n / max_count)
        print(f"    {h:02d}:00  {n:>6,}  {bar}")

    # =====================================================================
    # 6. Would Track C have alerted on any of these flows?
    # =====================================================================
    print()
    print("========== WOULD TRACK C HAVE FIRED ON ANY OF THESE? ==========")
    print("  (loading engine and scoring 2000 random rows; this validates the")
    print("   captured data 'looks benign' to the existing model)")
    from app.ml.inference import InferenceEngine
    eng = InferenceEngine.from_default_models(
        anomaly_alerts_enabled=False,
        anomaly_threshold=200.0,
    )
    sample = df.sample(n=min(2000, len(df)), random_state=13)
    bin_scores = []
    km_scores = []
    cat_scores = Counter()
    for _, row in sample.iterrows():
        feat = {c: float(row[c]) for c in eng.feature_names if c in row.index and pd.notna(row[c])}
        _alert, sc = eng._predict_one(
            eng.adapter.to_feature_vector(feat).reshape(-1),
            {"src_ip": row["__src_ip"], "src_port": int(row["__src_port"]),
             "dst_ip": row["__dst_ip"], "dst_port": int(row["__dst_port"]),
             "protocol_num": int(row["__protocol_num"]),
             "timestamp_ms": int(row["__timestamp_ms"])},
            {},
        )
        bin_scores.append(sc["binary_attack_prob"])
        km_scores.append(sc["kmeans_distance"])
        cat_scores[sc["pred_class"]] += 1
    bin_scores = np.array(bin_scores)
    km_scores = np.array(km_scores)
    print(f"  binary_attack_prob distribution (over 2000 random flows):")
    print(f"    median: {np.median(bin_scores)*100:.2f}%")
    print(f"    p95:    {np.percentile(bin_scores, 95)*100:.2f}%")
    print(f"    max:    {bin_scores.max()*100:.2f}%")
    print(f"    >= 0.83 (Track C threshold):     {(bin_scores >= 0.83).sum()}  flows")
    print(f"    >= 0.50:                          {(bin_scores >= 0.50).sum()}  flows")
    print(f"  kmeans_distance distribution:")
    print(f"    median: {np.median(km_scores):.2f}")
    print(f"    p95:    {np.percentile(km_scores, 95):.2f}")
    print(f"    max:    {km_scores.max():.2f}")
    print(f"    >= 200 (anomaly threshold):       {(km_scores >= 200).sum()}  flows")
    print(f"  predicted-class distribution:")
    for cls, n in cat_scores.most_common():
        print(f"    {cls:<14} {n:>4}   ({100*n/2000:.1f}%)")


_PORT_HINTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-server", 68: "DHCP-client", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 123: "NTP", 137: "NetBIOS-name", 138: "NetBIOS-dgm", 139: "NetBIOS-ssn",
    143: "IMAP", 161: "SNMP", 162: "SNMP-trap", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "syslog", 587: "SMTP-submit", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle",
    1701: "L2TP", 1723: "PPTP", 1812: "RADIUS", 1900: "SSDP",
    3306: "MySQL", 3389: "RDP", 3478: "STUN",
    5060: "SIP", 5222: "XMPP", 5353: "mDNS", 5355: "LLMNR", 5683: "CoAP",
    5900: "VNC", 5938: "TeamViewer",
    6660: "IRC", 6881: "BitTorrent",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 8883: "MQTT-S",
    9001: "Tor", 9100: "JetDirect", 27017: "MongoDB",
    49152: "dynamic/ephemeral",
}


def _port_hint(p: int) -> str:
    if p in _PORT_HINTS:
        return _PORT_HINTS[p]
    if p >= 49152:
        return "(ephemeral)"
    if p >= 1024:
        return "(registered/user)"
    return "(reserved)"


if __name__ == "__main__":
    main()
