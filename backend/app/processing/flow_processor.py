"""
NetGuard - FlowProcessor: inference + persistence + adaptive baseline.

The thin wrapper that ties the InferenceEngine to MongoDB. The capture
loop calls `processor.process(flow)` once per flow; everything else
happens automatically:

    1. Run inference on the flow.
    2. Build a compact flow document; insert into the time-series
       `flows` collection.
    3. If an alert was emitted, build a full Alert document; insert
       into `alerts`.
    4. Periodically (default every 5 min): refresh the K-Means anomaly
       threshold from the live local benign distribution and update
       the engine's runtime threshold — closing the cross-distribution
       drift loop.

Keeps inference.py free of any DB dependency. The engine can be unit-
tested in isolation; this layer is what runs in production.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from app.db.alert_store import AlertStore
from app.db.baseline import BASELINE_KEY, BaselineStore, BaselineSnapshot
from app.db.flow_store import FlowStore, build_flow_doc
from app.geo.geoip_lookup import GeoIPLookup, get_geoip
from app.ml.inference import Alert, InferenceEngine

logger = logging.getLogger(__name__)


@dataclass
class ProcessorStats:
    flows_seen: int = 0
    alerts_emitted: int = 0
    db_insert_failures: int = 0
    last_baseline_update_ts: float = 0.0
    last_baseline_snapshot: BaselineSnapshot | None = None


class FlowProcessor:
    """
    The capture-loop's per-flow entry point. Synchronous (the FastAPI
    layer wraps it in a thread). Inference engine + DB stores are all
    constructed once; reused for every flow.
    """

    def __init__(
        self,
        engine: InferenceEngine,
        flow_store: FlowStore | None = None,
        alert_store: AlertStore | None = None,
        baseline_store: BaselineStore | None = None,
        baseline_refresh_seconds: int = 300,  # 5 min — confirmed with user
        baseline_window_seconds: int = 600,   # look at last 10 min of benign for percentile estimation
        geoip: GeoIPLookup | None = None,
    ):
        self.engine = engine
        self.flow_store = flow_store or FlowStore()
        self.alert_store = alert_store or AlertStore()
        self.baseline_store = baseline_store or BaselineStore()
        self.baseline_refresh_seconds = baseline_refresh_seconds
        self.baseline_window_seconds = baseline_window_seconds
        # GeoIP enrichment runs per-flow. Shared singleton by default
        # so the .mmdb file handle + LRU cache are reused across processes.
        self.geoip = geoip if geoip is not None else get_geoip()
        self.stats = ProcessorStats()

        # On startup: try to load an existing baseline. If present, override
        # the engine's lab-derived anomaly threshold with the live one.
        self._load_initial_baseline()

    # -----------------------------------------------------------------------
    # Per-flow entry point
    # -----------------------------------------------------------------------

    def process(self, flow: Any) -> Alert | None:
        """
        Inference + persistence for a single flow. Always inserts into
        `flows`; inserts into `alerts` only if the engine produced an Alert.

        DB failures are logged but don't propagate — the inference loop
        keeps running even if Mongo hiccups (a network blip shouldn't
        crash the IDS).
        """
        self.stats.flows_seen += 1

        alert, scores = self.engine.classify_with_scores(flow)

        identity = self.engine._extract_identity(flow)
        feature_dict = self.engine.adapter.flow_to_features(flow)
        flow_stats = self.engine._extract_flow_stats(flow, feature_dict)
        prediction_dict = (alert.to_mongo_dict() if alert is not None else None)
        geo_dict = self._geo_for(identity)

        # Persist — pass `scores` so non-alerting flows still record the
        # model's actual output (not placeholder zeros). Lets the dashboard
        # surface "this flow was 79% binary, just below threshold."
        try:
            self.flow_store.insert_one(
                build_flow_doc(identity, flow_stats, prediction_dict,
                               scores=scores, geo=geo_dict),
            )
        except Exception as e:
            self.stats.db_insert_failures += 1
            logger.warning("flows insert failed: %s", e)

        if alert is not None:
            self.stats.alerts_emitted += 1
            try:
                self.alert_store.insert_one(alert)
            except Exception as e:
                self.stats.db_insert_failures += 1
                logger.warning("alerts insert failed: %s", e)

        # Periodic adaptive-baseline refresh (cheap to check; only triggers
        # the actual recompute every `baseline_refresh_seconds`).
        self._maybe_refresh_baseline()

        return alert

    def process_batch(self, flows: list) -> list[Alert | None]:
        """Vectorised path. Same persistence behaviour, fewer DB round-trips."""
        if not flows:
            return []

        alerts = self.engine.classify_batch(flows)
        flow_docs = []
        alert_objs = []

        for f, a in zip(flows, alerts):
            self.stats.flows_seen += 1
            identity = self.engine._extract_identity(f)
            feature_dict = self.engine.adapter.flow_to_features(f)
            flow_stats = self.engine._extract_flow_stats(f, feature_dict)
            pred = (a.to_mongo_dict() if a is not None else None)
            geo_dict = self._geo_for(identity)
            flow_docs.append(build_flow_doc(identity, flow_stats, pred, geo=geo_dict))
            if a is not None:
                self.stats.alerts_emitted += 1
                alert_objs.append(a)

        try:
            self.flow_store.insert_many(flow_docs)
        except Exception as e:
            self.stats.db_insert_failures += 1
            logger.warning("flows insert_many failed: %s", e)

        if alert_objs:
            try:
                self.alert_store.insert_many(alert_objs)
            except Exception as e:
                self.stats.db_insert_failures += 1
                logger.warning("alerts insert_many failed: %s", e)

        self._maybe_refresh_baseline()
        return alerts

    # -----------------------------------------------------------------------
    # Geo enrichment
    # -----------------------------------------------------------------------

    def _geo_for(self, identity: dict) -> dict | None:
        """Pick the 'remote' endpoint of the flow and look up its geo.

        Rule: prefer whichever endpoint is *not* internal (RFC1918). When
        both are internal (LAN-only traffic, e.g. Kali → host) or both
        are public (rare on a home network), we default to the
        destination — that's the typical 'who is this client/host
        talking to' framing the map will use.

        Returns a flat dict the flow_store builder consumes, or None if
        we have no useful geo data to attach (e.g. invalid IP).

        The `remote_ip` key carries the IP that was chosen — flow_store
        persists it so the world-map's arc aggregation can group by
        the public endpoint instead of dst_ip (avoids the bug where an
        inbound `8.8.8.8 → 192.168.1.2` flow gets plotted under the
        LAN IP labelled "United States").
        """
        try:
            src_ip = identity.get("src_ip") or ""
            dst_ip = identity.get("dst_ip") or ""
            src_geo = self.geoip.lookup(src_ip) if src_ip else None
            dst_geo = self.geoip.lookup(dst_ip) if dst_ip else None
            # Prefer the public endpoint as the "remote" we plot.
            if dst_geo is not None and not dst_geo.is_internal:
                chosen, remote_ip = dst_geo, dst_ip
            elif src_geo is not None and not src_geo.is_internal:
                chosen, remote_ip = src_geo, src_ip
            elif dst_geo is not None:
                chosen, remote_ip = dst_geo, dst_ip
            elif src_geo is not None:
                chosen, remote_ip = src_geo, src_ip
            else:
                return None
            return {
                "remote_ip":    remote_ip,
                "country_code": chosen.country_code,
                "country_name": chosen.country_name,
                "city":         chosen.city,
                "latitude":     chosen.latitude,
                "longitude":    chosen.longitude,
                "is_internal":  chosen.is_internal,
                "is_anycast":   chosen.is_anycast,
                "asn":          chosen.asn,
                "as_name":      chosen.as_name,
                "as_domain":    chosen.as_domain,
            }
        except Exception as e:
            logger.debug("geo lookup failed: %s", e)
            return None

    # -----------------------------------------------------------------------
    # Adaptive baseline integration
    # -----------------------------------------------------------------------

    def _load_initial_baseline(self) -> None:
        """At startup, if a baseline document already exists, apply it."""
        doc = self.baseline_store.get(BASELINE_KEY)
        if doc is None:
            logger.info("No live baseline yet — using lab-trained anomaly threshold")
            return
        live_threshold = float(doc.get("p99", self.engine.anomaly_threshold))
        logger.info(
            "Loaded existing baseline: p99=%.4f (replacing lab threshold %.4f)",
            live_threshold, self.engine.anomaly_threshold,
        )
        self.engine.anomaly_threshold = live_threshold

    def _maybe_refresh_baseline(self) -> None:
        """Trigger a baseline recompute if the refresh interval has elapsed."""
        now = time.time()
        if now - self.stats.last_baseline_update_ts < self.baseline_refresh_seconds:
            return
        self.stats.last_baseline_update_ts = now
        try:
            snap = self.baseline_store.update(
                flow_store=self.flow_store,
                window_seconds=self.baseline_window_seconds,
            )
            self.stats.last_baseline_snapshot = snap
            if snap.updated:
                # Adopt the new live threshold immediately.
                self.engine.anomaly_threshold = snap.p99
                logger.info(
                    "Adaptive baseline applied: p99=%.4f (n=%d benign samples)",
                    snap.p99, snap.n_samples,
                )
            else:
                logger.debug("Baseline refresh skipped: %s", snap.skipped_reason)
        except Exception as e:
            logger.warning("Baseline refresh failed: %s", e)
