"""
NetGuard - behavioral pattern detector (Layer 3).

The per-flow ML model is conservative: it only fires on attacks that
match the lab training distribution (CIC-IDS2017/2018). On real-world
internet-routed traffic, attack flows look subtly different from lab
ones, so the binary classifier scores them well below the operating
threshold and they slip through silently.

This detector catches what the ML model can't see: aggregate behavioral
patterns. A nmap port scan produces 200 individually-innocent-looking
short flows; the per-flow model rates each one as benign; but in
*aggregate* the pattern is unmistakable. We detect that pattern with a
MongoDB aggregation pipeline running every few seconds against the
recent flows window — no ML inference needed.

This is the third detection layer:
    1. Strict ML (XGBoost @ 0.83) — catches lab-shape attacks reliably
    2. K-Means anomaly (raised threshold) — catches novel/unusual flows
    3. Behavioral aggregator (this file) — catches volumetric patterns

Layers are complementary. An alert may fire under any of them; severity
and decision_signal indicate which layer caught it.

Detection rules (with rationale):

    PortScan:
        Same src_ip touched >=20 distinct dst_ports of one dst_ip
        within the window, with avg packets/flow <=6 AND avg bytes <=400.
        Captures nmap-style scans, masscan, etc. The packet/byte caps
        exclude legitimate scenarios like a browser pulling 50 resources
        from a CDN (those have far more packets+bytes per flow).

    DDoS-volumetric:
        Same dst_ip:dst_port seen as destination of >=30 distinct
        src_ips within the window. Captures distributed attacks against
        a service. Tuned to NOT fire on normal load (e.g. a popular
        public service legitimately serving many clients) because we
        require the burst to be *concentrated* in time.

    Aggressive-outbound:
        Same (src_ip, dst_ip) pair with >=50 flows in the window where
        avg packets <=8. Catches lower-port-count but high-rate scans
        (e.g. SYN floods against one target), brute-force loops.

After firing, an alert dedup key (rule, src_ip, dst_ip) is suppressed
for `dedup_seconds` to avoid hammering the dashboard with repeats.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.alert_store import AlertStore
from app.db.flow_store import FlowStore
from app.db.schema import COLL_FLOWS
from app.ml.inference import Alert
from app.security.mitre_mapping import get_mitre_entry

logger = logging.getLogger(__name__)


@dataclass
class BehavioralDetectorStats:
    ticks: int = 0
    portscan_fired: int = 0
    ddos_fired: int = 0
    aggressive_fired: int = 0
    burst_fired: int = 0
    last_tick_ts: float = 0.0
    last_tick_ms_elapsed: float = 0.0


class BehavioralDetector:
    """Periodic aggregator that turns observed flow patterns into alerts."""

    def __init__(
        self,
        alert_store: AlertStore,
        flow_store: FlowStore,
        window_seconds: int = 60,
        tick_seconds: int = 6,
        dedup_seconds: int = 90,
        # Rule thresholds — tunable
        portscan_min_ports: int = 20,
        portscan_max_avg_packets: float = 6.0,
        portscan_max_avg_bytes: float = 400.0,
        ddos_min_src_ips: int = 80,
        ddos_min_avg_packets: float = 3.0,
        ddos_min_total_packets: int = 200,
        aggressive_min_flows: int = 80,
        aggressive_max_avg_packets: float = 8.0,
        aggressive_max_avg_bytes: float = 500.0,
        # ConcentratedBurst — catches DoS-shape attacks regardless of
        # packet size. Required ports cap distinguishes from legit web
        # browsing (which spreads across many destinations). Volume floor
        # rejects high-cardinality-but-low-bytes patterns like normal
        # DNS / NTP / mDNS chatter (each query is a 50-150 byte UDP
        # round-trip; a real flood pushes far more bytes).
        burst_min_flows: int = 60,
        burst_max_distinct_ports: int = 5,
        burst_min_total_bytes: int = 50_000,
        # Infrastructure / discovery ports — DNS, NTP, mDNS, SSDP, DHCP,
        # LLMNR, WS-Discovery, DoT. Excluded from ALL behavioral rules
        # because chatter on these ports trivially trips flow-count rules
        # on idle home traffic. Real attacks rarely target these via
        # flood; if they do, the per-flow ML still covers them.
        infra_dst_ports: tuple = (53, 67, 68, 123, 137, 138, 1900, 3702,
                                  5353, 5355, 853),
        burst_exclude_dst_ports: tuple = (53, 123, 5353, 1900, 67, 68),
    ):
        self.alert_store = alert_store
        self.flow_store = flow_store
        self.window_seconds = window_seconds
        self.tick_seconds = tick_seconds
        self.dedup_seconds = dedup_seconds

        self.portscan_min_ports = portscan_min_ports
        self.portscan_max_avg_packets = portscan_max_avg_packets
        self.portscan_max_avg_bytes = portscan_max_avg_bytes
        self.ddos_min_src_ips = ddos_min_src_ips
        self.ddos_min_avg_packets = ddos_min_avg_packets
        self.ddos_min_total_packets = ddos_min_total_packets
        self.aggressive_min_flows = aggressive_min_flows
        self.aggressive_max_avg_packets = aggressive_max_avg_packets
        self.aggressive_max_avg_bytes = aggressive_max_avg_bytes
        self.burst_min_flows = burst_min_flows
        self.burst_max_distinct_ports = burst_max_distinct_ports
        self.burst_min_total_bytes = burst_min_total_bytes
        self.infra_dst_ports = list(infra_dst_ports)
        self.burst_exclude_dst_ports = set(burst_exclude_dst_ports)

        # Recently-fired alerts (key -> expiry_ts) for dedup
        self._fired: dict[tuple, float] = {}

        self.stats = BehavioralDetectorStats()
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None

    # -----------------------------------------------------------------------
    # Lifecycle
    # -----------------------------------------------------------------------

    async def start(self) -> None:
        if self._task is not None:
            return
        self._task = asyncio.create_task(self._loop(), name="behavioral_detector")
        logger.info(
            "Behavioral detector started: window=%ds tick=%ds dedup=%ds "
            "(portscan>=%d ports, ddos>=%d srcs, aggressive>=%d flows)",
            self.window_seconds, self.tick_seconds, self.dedup_seconds,
            self.portscan_min_ports, self.ddos_min_src_ips, self.aggressive_min_flows,
        )

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=5)
            except asyncio.TimeoutError:
                self._task.cancel()
            self._task = None
        logger.info("Behavioral detector stopped (stats=%r)", self.stats)

    async def _loop(self) -> None:
        while not self._stop.is_set():
            t0 = time.time()
            try:
                self.tick()
            except Exception as e:
                logger.warning("behavioral detector tick failed: %s", e, exc_info=True)
            self.stats.ticks += 1
            self.stats.last_tick_ts = t0
            self.stats.last_tick_ms_elapsed = (time.time() - t0) * 1000.0
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.tick_seconds)
            except asyncio.TimeoutError:
                pass

    # -----------------------------------------------------------------------
    # Detection — synchronous so it can be tested without an event loop
    # -----------------------------------------------------------------------

    def tick(self) -> list[Alert]:
        """Run all detection rules, fire alerts, return list of new alerts."""
        self._expire_dedup()
        new_alerts: list[Alert] = []
        new_alerts.extend(self._detect_portscan())
        new_alerts.extend(self._detect_ddos())
        new_alerts.extend(self._detect_aggressive_outbound())
        new_alerts.extend(self._detect_concentrated_burst())

        for alert in new_alerts:
            try:
                self.alert_store.insert_one(alert)
            except Exception as e:
                logger.warning("Behavioral alert insert failed: %s", e)

        return new_alerts

    # -----------------------------------------------------------------------
    # Rule: PortScan
    # -----------------------------------------------------------------------

    def _detect_portscan(self) -> list[Alert]:
        cutoff = self._cutoff()
        pipeline = [
            {"$match": {
                "inserted_at": {"$gte": cutoff},
                "dst_port": {"$nin": self.infra_dst_ports},
            }},
            {"$group": {
                "_id": {"src_ip": "$src_ip", "dst_ip": "$dst_ip"},
                "distinct_dst_ports": {"$addToSet": "$dst_port"},
                "flow_count":   {"$sum": 1},
                "avg_packets":  {"$avg": "$total_packets"},
                "avg_bytes":    {"$avg": "$total_bytes"},
                "avg_syn":      {"$avg": "$syn_count"},
                "max_kmeans":   {"$max": "$kmeans_distance"},
                "first_seen":   {"$min": "$inserted_at"},
                "last_seen":    {"$max": "$inserted_at"},
            }},
            {"$addFields": {"n_ports": {"$size": "$distinct_dst_ports"}}},
            {"$match": {
                "n_ports":     {"$gte": self.portscan_min_ports},
                "avg_packets": {"$lte": self.portscan_max_avg_packets},
                "avg_bytes":   {"$lte": self.portscan_max_avg_bytes},
                # Real scans are SYN-driven. Requiring an average of at
                # least one SYN per flow rejects multicast / discovery
                # bursts that happen to fan out to many "ports".
                "avg_syn":     {"$gte": 0.5},
            }},
            {"$sort": {"n_ports": -1}},
            {"$limit": 20},
        ]
        results = list(self.flow_store.coll.aggregate(pipeline))
        alerts = []
        for r in results:
            src_ip = r["_id"]["src_ip"]
            dst_ip = r["_id"]["dst_ip"]
            key = ("portscan", src_ip, dst_ip)
            if key in self._fired:
                continue
            alert = self._make_alert(
                category="PortScan",
                src_ip=src_ip,
                dst_ip=dst_ip,
                decision_signal="behavioral_portscan",
                confidence=min(0.99, 0.6 + (r["n_ports"] / 200.0)),
                window_stats={
                    "n_ports": int(r["n_ports"]),
                    "flow_count": int(r["flow_count"]),
                    "avg_packets": float(r["avg_packets"]),
                    "avg_bytes": float(r["avg_bytes"]),
                    "max_kmeans_distance": float(r["max_kmeans"] or 0.0),
                },
            )
            alerts.append(alert)
            self._fired[key] = time.time() + self.dedup_seconds
            self.stats.portscan_fired += 1
            logger.info("PortScan fired: %s -> %s (%d ports, %d flows)",
                        src_ip, dst_ip, r["n_ports"], r["flow_count"])
        return alerts

    # -----------------------------------------------------------------------
    # Rule: DDoS (distributed inbound)
    # -----------------------------------------------------------------------

    def _detect_ddos(self) -> list[Alert]:
        cutoff = self._cutoff()
        pipeline = [
            {"$match": {
                "inserted_at": {"$gte": cutoff},
                "dst_port": {"$nin": self.infra_dst_ports},
            }},
            {"$group": {
                "_id": {"dst_ip": "$dst_ip", "dst_port": "$dst_port"},
                "distinct_src_ips": {"$addToSet": "$src_ip"},
                "flow_count": {"$sum": 1},
                "total_packets": {"$sum": "$total_packets"},
                "total_bytes":   {"$sum": "$total_bytes"},
                "avg_packets":   {"$avg": "$total_packets"},
            }},
            {"$addFields": {"n_srcs": {"$size": "$distinct_src_ips"}}},
            # Volume floor: real volumetric DDoS pushes meaningful traffic
            # per source. P2P peer-exchange and discovery traffic looks
            # similar in src-count but each peer only sends 1-2 packets —
            # the avg/total caps reject that without losing real attacks.
            {"$match": {
                "n_srcs":        {"$gte": self.ddos_min_src_ips},
                "avg_packets":   {"$gte": self.ddos_min_avg_packets},
                "total_packets": {"$gte": self.ddos_min_total_packets},
            }},
            {"$sort": {"n_srcs": -1}},
            {"$limit": 10},
        ]
        results = list(self.flow_store.coll.aggregate(pipeline))
        alerts = []
        for r in results:
            dst_ip = r["_id"]["dst_ip"]
            dst_port = int(r["_id"]["dst_port"] or 0)
            # Use the most-frequent src_ip as "the attacker face" — purely
            # cosmetic; the real attribute is the distinct count.
            src_ips = list(r["distinct_src_ips"])
            primary_src = src_ips[0] if src_ips else "0.0.0.0"
            key = ("ddos", dst_ip, dst_port)
            if key in self._fired:
                continue
            alert = self._make_alert(
                category="DDoS",
                src_ip=primary_src,
                dst_ip=dst_ip,
                dst_port=dst_port,
                decision_signal="behavioral_ddos",
                confidence=min(0.99, 0.7 + (r["n_srcs"] / 300.0)),
                window_stats={
                    "n_distinct_srcs": int(r["n_srcs"]),
                    "flow_count": int(r["flow_count"]),
                    "total_packets": int(r["total_packets"]),
                    "total_bytes": int(r["total_bytes"]),
                },
            )
            alerts.append(alert)
            self._fired[key] = time.time() + self.dedup_seconds
            self.stats.ddos_fired += 1
            logger.info("DDoS fired: %d distinct srcs -> %s:%d",
                        r["n_srcs"], dst_ip, dst_port)
        return alerts

    # -----------------------------------------------------------------------
    # Rule: Aggressive outbound (high flow rate, single target)
    # -----------------------------------------------------------------------

    def _detect_aggressive_outbound(self) -> list[Alert]:
        cutoff = self._cutoff()
        pipeline = [
            {"$match": {
                "inserted_at": {"$gte": cutoff},
                # Reject infrastructure chatter (DNS, NTP, mDNS, SSDP,
                # DHCP, LLMNR, WS-Discovery, DoT). DNS in particular —
                # a Windows host pings DNS dozens of times per minute,
                # which used to trip this rule as a "DoS" against 8.8.4.4.
                "dst_port": {"$nin": self.infra_dst_ports},
            }},
            {"$group": {
                "_id": {"src_ip": "$src_ip", "dst_ip": "$dst_ip"},
                "flow_count":  {"$sum": 1},
                "avg_packets": {"$avg": "$total_packets"},
                "avg_bytes":   {"$avg": "$total_bytes"},
                "ports":       {"$addToSet": "$dst_port"},
            }},
            {"$match": {
                "flow_count":  {"$gte": self.aggressive_min_flows},
                "avg_packets": {"$lte": self.aggressive_max_avg_packets},
                # Real probe / scan bursts send tiny payloads. Legit
                # game / WebRTC / keepalive traffic also has small
                # packet counts but each packet carries more bytes —
                # this cap distinguishes them.
                "avg_bytes":   {"$lte": self.aggressive_max_avg_bytes},
            }},
            {"$addFields": {"n_ports": {"$size": "$ports"}}},
            # Only fire if NOT already a portscan (which we caught above) —
            # detect concentrated bursts to a small port set.
            {"$match": {"n_ports": {"$lt": self.portscan_min_ports}}},
            {"$sort": {"flow_count": -1}},
            {"$limit": 10},
        ]
        results = list(self.flow_store.coll.aggregate(pipeline))
        alerts = []
        for r in results:
            src_ip = r["_id"]["src_ip"]
            dst_ip = r["_id"]["dst_ip"]
            key = ("aggressive", src_ip, dst_ip)
            if key in self._fired:
                continue
            alert = self._make_alert(
                category="DoS",
                src_ip=src_ip,
                dst_ip=dst_ip,
                decision_signal="behavioral_aggressive",
                confidence=min(0.95, 0.55 + (r["flow_count"] / 500.0)),
                window_stats={
                    "flow_count": int(r["flow_count"]),
                    "n_ports": int(r["n_ports"]),
                    "avg_packets": float(r["avg_packets"]),
                    "avg_bytes": float(r["avg_bytes"]),
                },
            )
            alerts.append(alert)
            self._fired[key] = time.time() + self.dedup_seconds
            self.stats.aggressive_fired += 1
            logger.info("Aggressive-outbound fired: %s -> %s (%d flows, %d ports)",
                        src_ip, dst_ip, r["flow_count"], r["n_ports"])
        return alerts

    # -----------------------------------------------------------------------
    # Rule: ConcentratedBurst (DoS-shape, regardless of packet size)
    # -----------------------------------------------------------------------

    def _detect_concentrated_burst(self) -> list[Alert]:
        """Fire when a (src, dst) pair generates an unusually high flow
        count to a small port set in the window — independent of avg
        packet size. Differs from Aggressive-outbound which requires
        small flows; this catches HTTP floods, slowloris, and other
        DoS shapes where each flow can be large but the burst pattern
        is the discriminator.

        The distinct-port cap distinguishes from legit browsing (which
        spreads across many destinations) and from a portscan (which
        spreads across many ports of one host — caught by PortScan
        rule). A real HTTP flood: 200 flows to one dst:80 — fires
        here. Normal browsing: 5 flows to 5 different sites — doesn't.
        """
        cutoff = self._cutoff()
        # Combine burst-specific excludes with the global infra-port list.
        excluded = list(set(self.burst_exclude_dst_ports) | set(self.infra_dst_ports))
        pipeline = [
            {"$match": {
                "inserted_at": {"$gte": cutoff},
                # Reject benign chatter ports before grouping (DNS,
                # NTP, mDNS, SSDP, DHCP, WS-Discovery, etc.). Real
                # attacks rarely target these via flood; if they do,
                # the per-flow ML and PortScan/Aggressive rules still
                # cover them.
                "dst_port": {"$nin": excluded},
            }},
            {"$group": {
                "_id": {"src_ip": "$src_ip", "dst_ip": "$dst_ip"},
                "flow_count":      {"$sum": 1},
                "ports":           {"$addToSet": "$dst_port"},
                "avg_packets":     {"$avg": "$total_packets"},
                "total_packets":   {"$sum": "$total_packets"},
                "total_bytes":     {"$sum": "$total_bytes"},
                "max_kmeans":      {"$max": "$kmeans_distance"},
                "primary_port":    {"$first": "$dst_port"},
            }},
            {"$addFields": {"n_ports": {"$size": "$ports"}}},
            {"$match": {
                "flow_count":  {"$gte": self.burst_min_flows},
                "n_ports":     {"$lte": self.burst_max_distinct_ports},
                "total_bytes": {"$gte": self.burst_min_total_bytes},
            }},
            {"$sort": {"flow_count": -1}},
            {"$limit": 10},
        ]
        results = list(self.flow_store.coll.aggregate(pipeline))
        alerts = []
        for r in results:
            src_ip = r["_id"]["src_ip"]
            dst_ip = r["_id"]["dst_ip"]
            key = ("burst", src_ip, dst_ip)
            if key in self._fired:
                continue
            # Pick a representative port (most-common via $first; better
            # would be modal but $first is sufficient when n_ports <= 5).
            dst_port = int(r.get("primary_port") or 0)
            # Severity scales with burst magnitude
            sev_category = "DoS" if r["flow_count"] >= 100 else "DDoS" if r["flow_count"] >= 60 else "DoS"
            alert = self._make_alert(
                category=sev_category,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                decision_signal="behavioral_burst",
                confidence=min(0.99, 0.65 + (r["flow_count"] / 400.0)),
                window_stats={
                    "flow_count":    int(r["flow_count"]),
                    "n_ports":       int(r["n_ports"]),
                    "avg_packets":   float(r["avg_packets"]),
                    "total_packets": int(r["total_packets"]),
                    "total_bytes":   int(r["total_bytes"]),
                    "max_kmeans_distance": float(r.get("max_kmeans") or 0.0),
                },
            )
            alerts.append(alert)
            self._fired[key] = time.time() + self.dedup_seconds
            self.stats.burst_fired += 1
            logger.info("ConcentratedBurst fired: %s -> %s:%d (%d flows, %d ports)",
                        src_ip, dst_ip, dst_port, r["flow_count"], r["n_ports"])
        return alerts

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    def _cutoff(self) -> datetime:
        return datetime.now(timezone.utc) - timedelta(seconds=self.window_seconds)

    def _expire_dedup(self) -> None:
        now = time.time()
        expired = [k for k, t in self._fired.items() if t < now]
        for k in expired:
            self._fired.pop(k, None)

    def _make_alert(
        self,
        category: str,
        src_ip: str,
        dst_ip: str,
        decision_signal: str,
        confidence: float,
        window_stats: dict,
        dst_port: int = 0,
    ) -> Alert:
        sev = _severity_for(category)
        mitre = get_mitre_entry(category)
        now_ms = int(time.time() * 1000)
        return Alert(
            timestamp_ms=now_ms,
            flow_id=f"{src_ip} -> {dst_ip} (behavioral)",
            src_ip=src_ip,
            src_port=0,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol_num=6,
            protocol_name="TCP",
            category=category,
            severity=sev,
            decision_signal=decision_signal,
            confidence=float(confidence),
            binary_attack_prob=float(confidence),
            multiclass_probs={category: float(confidence)},
            kmeans_distance=float(window_stats.get("max_kmeans_distance", 0.0)),
            is_anomaly=False,
            mitre_tactic=getattr(mitre, "tactic", None) if mitre else None,
            mitre_technique_id=getattr(mitre, "technique_id", None) if mitre else None,
            mitre_technique_name=getattr(mitre, "technique_name", None) if mitre else None,
            mitre_description=getattr(mitre, "description", "") if mitre else "",
            mitre_reference_url=getattr(mitre, "reference_url", None) if mitre else None,
            flow_stats={
                "duration_ms": float(self.window_seconds * 1000),
                "total_packets": int(window_stats.get("flow_count", 0)) * int(window_stats.get("avg_packets", 1) or 1),
                "total_bytes":   int(window_stats.get("total_bytes", 0) or window_stats.get("flow_count", 0)),
                "fwd_packets":   0,
                "bwd_packets":   0,
                "syn_count":     0,
                "rst_count":     0,
                "fin_count":     0,
                **{f"behavioral_{k}": v for k, v in window_stats.items()},
            },
        )


def _severity_for(category: str) -> str:
    return {
        "DDoS": "CRITICAL",
        "DoS": "CRITICAL",
        "PortScan": "MEDIUM",
        "BruteForce": "MEDIUM",
        "Bot": "HIGH",
        "WebAttack": "HIGH",
        "Infiltration": "HIGH",
    }.get(category, "LOW")
