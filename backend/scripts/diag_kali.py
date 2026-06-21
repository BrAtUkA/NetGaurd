"""Diagnostic: where is the Kali VM's traffic going?"""
import sys
from pathlib import Path
_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

from app.db.flow_store import FlowStore
from collections import Counter, defaultdict

fs = FlowStore()
flows = fs.recent(n_seconds=3600, limit=10000)
print(f"Total flows in last hour: {len(flows)}\n")

# Every Kali-involved flow in detail
kali_flows = [f for f in flows if f.get("src_ip") == "192.168.1.227" or f.get("dst_ip") == "192.168.1.227"]
print(f"KALI-INVOLVED FLOWS: {len(kali_flows)}")
for f in kali_flows:
    print(f"  {f.get('src_ip'):<18}:{f.get('src_port'):<6} -> "
          f"{f.get('dst_ip'):<18}:{f.get('dst_port'):<6}  "
          f"proto={f.get('protocol_name')}  "
          f"pkts={f.get('total_packets')}  "
          f"bytes={f.get('total_bytes')}  "
          f"dur={f.get('duration_ms')}ms")

# How many flows from each LAN source ip
print("\n\nLAN SOURCE IPs (src in 192.168.1.x):")
lan_srcs = Counter(
    f.get("src_ip") for f in flows
    if str(f.get("src_ip", "")).startswith("192.168.1.")
)
for ip, n in lan_srcs.most_common():
    marker = "  <-- Kali" if ip == "192.168.1.227" else ""
    print(f"  {ip:<18} {n:>5} flows{marker}")

# Look at the timestamp distribution of Kali flows
print("\n\nKALI FLOW TIMESTAMPS:")
for f in sorted(kali_flows, key=lambda x: x.get("timestamp_ms", 0)):
    import datetime
    ts = f.get("timestamp_ms", 0) / 1000
    ts_str = datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")
    print(f"  {ts_str}  {f.get('src_ip')} -> {f.get('dst_ip')}:{f.get('dst_port')}")

# Did ANY flow have a high pkt count from a LAN source?
print("\n\nLAN-LAN flow shapes (top 10 by packet count):")
lan_lan = [f for f in flows
           if str(f.get("src_ip", "")).startswith("192.168.1.")
           and str(f.get("dst_ip", "")).startswith("192.168.1.")]
print(f"  total LAN-LAN flows: {len(lan_lan)}")
for f in sorted(lan_lan, key=lambda x: -x.get("total_packets", 0))[:10]:
    print(f"  {f.get('src_ip'):<18} -> {f.get('dst_ip'):<18}:{f.get('dst_port')}  pkts={f.get('total_packets')}  proto={f.get('protocol_name')}")
