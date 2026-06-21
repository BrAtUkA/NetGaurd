"""
NetGuard - FlowContextTracker: temporal/behavioral features per flow.

The core problem with Track A/B/C: the model classifies every flow in
isolation. A port scan looks like 200 individually-innocent one-packet
flows; a DDoS looks like 1000 individually-tiny flows; an exfil looks
like one large flow. The per-flow features don't encode the *aggregate
pattern* — that signal lives in the rolling history of recent flows.

The FlowContextTracker adds 10 features per flow at classify time that
encode "what else is going on around this flow":

    ctx_src_flows_5s              — burst signal from this src
    ctx_src_flows_60s             — sustained activity
    ctx_src_distinct_dst_ports_60s — port-scan signal
    ctx_src_distinct_dst_ips_60s   — subnet-sweep signal
    ctx_dst_distinct_src_ips_60s   — inbound-DDoS signal
    ctx_src_byte_rate_30s         — outbound rate (exfil)
    ctx_pair_flows_60s            — flow rate per (src,dst) pair
    ctx_pair_avg_packets_60s      — burst-shape inside the pair
    is_internal_to_internal       — both endpoints in RFC1918
    is_outbound_to_internet       — internal -> external

With these features added to the input vector, the same XGBoost model
can see "this flow is one of 200 from the same source" without needing
a separate aggregation layer. The detection becomes one decision, one
threshold — no rule stacking.

USAGE
=====

Online (production capture loop):
    tracker = FlowContextTracker()
    for flow in streamer:
        ts_ms = flow.bidirectional_last_seen_ms
        ctx = tracker.observe(
            src_ip=flow.src_ip, dst_ip=flow.dst_ip,
            src_port=flow.src_port, dst_port=flow.dst_port,
            timestamp_ms=ts_ms,
            packets=flow.bidirectional_packets,
            bytes_=flow.bidirectional_bytes,
        )
        # ctx is a dict of the 10 context features above
        # caller appends ctx values to the feature vector before classify

Offline (training-time replay over collected CSV):
    tracker = FlowContextTracker()
    rows_sorted = df.sort_values("__timestamp_ms")
    for row in rows_sorted.itertuples():
        ctx = tracker.observe(...)
        # write ctx columns alongside the existing feature columns

The tracker is **stateful** and **chronological**. Calling .observe() in
non-time-order will produce wrong context. The online path is naturally
chronological because NFStream emits flows in finalization order, which
is close enough to chronological for our 60-second windows.

MEMORY
======

The tracker keeps per-IP sliding-window deques. Old entries are evicted
when their age exceeds `window_seconds_max` (default 60s). At ~50 fps
sustained, the largest deque has at most ~3000 entries; total state is
a few MB even for a busy network. The tracker also periodically prunes
empty deques so we don't accumulate stale src_ip keys forever.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import deque, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterator

logger = logging.getLogger(__name__)


# The 10 context feature names — order matters for the model's feature
# vector. Append these AFTER the existing 69 CIC features. Total = 79.
CONTEXT_FEATURE_NAMES = [
    "ctx_src_flows_5s",
    "ctx_src_flows_60s",
    "ctx_src_distinct_dst_ports_60s",
    "ctx_src_distinct_dst_ips_60s",
    "ctx_dst_distinct_src_ips_60s",
    "ctx_src_byte_rate_30s",
    "ctx_pair_flows_60s",
    "ctx_pair_avg_packets_60s",
    "is_internal_to_internal",
    "is_outbound_to_internet",
]


# -----------------------------------------------------------------------------
# Per-IP rolling state
# -----------------------------------------------------------------------------

@dataclass
class _PerSrcState:
    """Sliding window state for a single src_ip."""
    flows: deque = field(default_factory=deque)
    # Each entry: (timestamp_ms, dst_ip, dst_port, packets, bytes_, peer_key)
    # Cached aggregates (cheap to recompute on prune):
    last_seen_ms: int = 0


@dataclass
class _PerDstState:
    """Sliding window state for a single dst_ip."""
    inbound_srcs: deque = field(default_factory=deque)
    # Each entry: (timestamp_ms, src_ip)
    last_seen_ms: int = 0


@dataclass
class _PerPairState:
    """Sliding window state for a (src_ip, dst_ip) pair."""
    flows: deque = field(default_factory=deque)
    # Each entry: (timestamp_ms, packets, bytes_)
    last_seen_ms: int = 0


# -----------------------------------------------------------------------------
# Tracker
# -----------------------------------------------------------------------------

class FlowContextTracker:
    """
    Maintains rolling per-src / per-dst / per-pair windows over the recent
    flow history; computes 10 context features per observed flow.

    Thread-unsafe by design — single-threaded use in the capture loop is
    fine; for parallel callers wrap with a lock. The training-time use
    is also single-threaded (chronological replay).
    """

    def __init__(
        self,
        window_short_ms: int = 5_000,
        window_med_ms:   int = 30_000,
        window_long_ms:  int = 60_000,
        prune_every_n_observations: int = 1024,
    ):
        self.window_short_ms = window_short_ms
        self.window_med_ms = window_med_ms
        self.window_long_ms = window_long_ms
        self.window_max_ms = max(window_short_ms, window_med_ms, window_long_ms)

        self._by_src: dict[str, _PerSrcState] = defaultdict(_PerSrcState)
        self._by_dst: dict[str, _PerDstState] = defaultdict(_PerDstState)
        self._by_pair: dict[tuple, _PerPairState] = defaultdict(_PerPairState)

        self._n_obs = 0
        self._prune_every = prune_every_n_observations

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------

    def observe(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        timestamp_ms: int,
        packets: int,
        bytes_: int,
    ) -> dict[str, float]:
        """
        Add this flow to the rolling state and return the context-feature
        dict computed using state up to AND INCLUDING this flow.

        Including the current flow in the context (rather than excluding
        it) matches how the features would be computed at training time
        when iterating chronologically — the model sees the flow's own
        contribution to the window. For most attacks that's what we want:
        a single flow doesn't usually trip thresholds, but the flow plus
        its history does.
        """
        self._n_obs += 1

        # Record the new flow in each rolling structure
        src_state = self._by_src[src_ip]
        src_state.flows.append((timestamp_ms, dst_ip, dst_port, packets, bytes_))
        src_state.last_seen_ms = timestamp_ms

        dst_state = self._by_dst[dst_ip]
        dst_state.inbound_srcs.append((timestamp_ms, src_ip))
        dst_state.last_seen_ms = timestamp_ms

        pair_key = (src_ip, dst_ip)
        pair_state = self._by_pair[pair_key]
        pair_state.flows.append((timestamp_ms, packets, bytes_))
        pair_state.last_seen_ms = timestamp_ms

        # Evict expired entries before computing aggregates
        self._evict_old(src_state.flows, timestamp_ms, self.window_max_ms, idx=0)
        self._evict_old(dst_state.inbound_srcs, timestamp_ms, self.window_long_ms, idx=0)
        self._evict_old(pair_state.flows, timestamp_ms, self.window_long_ms, idx=0)

        # Periodic global prune (drop empty / very stale keys)
        if self._n_obs % self._prune_every == 0:
            self._prune_stale(timestamp_ms)

        # Compute the context features
        cutoff_5s  = timestamp_ms - self.window_short_ms
        cutoff_30s = timestamp_ms - self.window_med_ms
        cutoff_60s = timestamp_ms - self.window_long_ms

        # src-side aggregates
        src_5s = 0
        src_60s = len(src_state.flows)
        src_distinct_dst_ports: set = set()
        src_distinct_dst_ips:   set = set()
        src_bytes_30s = 0
        for (ts, d_ip, d_port, _pkts, b_) in src_state.flows:
            if ts >= cutoff_5s:
                src_5s += 1
            if ts >= cutoff_60s:
                src_distinct_dst_ports.add(d_port)
                src_distinct_dst_ips.add(d_ip)
            if ts >= cutoff_30s:
                src_bytes_30s += b_

        # dst-side aggregate
        dst_distinct_srcs: set = set()
        for (ts, s_ip) in dst_state.inbound_srcs:
            if ts >= cutoff_60s:
                dst_distinct_srcs.add(s_ip)

        # pair-side aggregates
        pair_flows = len(pair_state.flows)
        pair_total_packets = 0
        for (ts, p, _b) in pair_state.flows:
            pair_total_packets += p
        pair_avg_packets = (pair_total_packets / pair_flows) if pair_flows else 0.0

        # Topology booleans
        internal_src = _is_rfc1918(src_ip)
        internal_dst = _is_rfc1918(dst_ip)
        is_int_to_int = 1.0 if (internal_src and internal_dst) else 0.0
        is_out_internet = 1.0 if (internal_src and not internal_dst) else 0.0

        # 30-sec byte rate (bytes/sec)
        src_byte_rate_30s = src_bytes_30s / max(1, self.window_med_ms / 1000)

        return {
            "ctx_src_flows_5s":               float(src_5s),
            "ctx_src_flows_60s":              float(src_60s),
            "ctx_src_distinct_dst_ports_60s": float(len(src_distinct_dst_ports)),
            "ctx_src_distinct_dst_ips_60s":   float(len(src_distinct_dst_ips)),
            "ctx_dst_distinct_src_ips_60s":   float(len(dst_distinct_srcs)),
            "ctx_src_byte_rate_30s":          float(src_byte_rate_30s),
            "ctx_pair_flows_60s":             float(pair_flows),
            "ctx_pair_avg_packets_60s":       float(pair_avg_packets),
            "is_internal_to_internal":        float(is_int_to_int),
            "is_outbound_to_internet":        float(is_out_internet),
        }

    def reset(self) -> None:
        """Reset all state — useful between training runs or test cases."""
        self._by_src.clear()
        self._by_dst.clear()
        self._by_pair.clear()
        self._n_obs = 0

    def state_summary(self) -> dict[str, int]:
        """How much memory state is the tracker holding? (for monitoring)"""
        return {
            "n_src_keys": len(self._by_src),
            "n_dst_keys": len(self._by_dst),
            "n_pair_keys": len(self._by_pair),
            "total_src_flows": sum(len(s.flows) for s in self._by_src.values()),
            "total_dst_inbound": sum(len(s.inbound_srcs) for s in self._by_dst.values()),
            "total_pair_flows": sum(len(s.flows) for s in self._by_pair.values()),
            "n_observations": self._n_obs,
        }

    # -------------------------------------------------------------------------
    # Internal
    # -------------------------------------------------------------------------

    @staticmethod
    def _evict_old(dq: deque, now_ms: int, max_age_ms: int, idx: int = 0) -> None:
        """Pop entries from the left while their timestamp (entry[idx]) is older than `now - max_age`."""
        cutoff = now_ms - max_age_ms
        while dq and dq[0][idx] < cutoff:
            dq.popleft()

    def _prune_stale(self, now_ms: int) -> None:
        """Drop keys whose last_seen is older than the longest window."""
        cutoff = now_ms - self.window_max_ms

        for d in (self._by_src, self._by_dst, self._by_pair):
            stale = [k for k, v in d.items() if v.last_seen_ms < cutoff]
            for k in stale:
                d.pop(k, None)


# -----------------------------------------------------------------------------
# RFC1918 / RFC4193 helper
# -----------------------------------------------------------------------------

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("127.0.0.0/8"),      # loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("::1/128"),
]


def _is_rfc1918(ip_str: str) -> bool:
    """True if ip_str is in any private / link-local / loopback range."""
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for net in _PRIVATE_NETS:
        if ip.version == net.version and ip in net:
            return True
    return False
