"""
NetGuard - flows collection insert/query API.

The `flows` collection is a time-series collection storing one document per
flow that runs through inference, regardless of alert status. Used for:
  * Forensic timeline reconstruction ("everything from this IP in last 1h")
  * Adaptive K-Means baseline computation (sample of confirmed-benign flows)
  * Aggregation pipelines for the dashboard

We deliberately do NOT store the full 69-feature vector here — at realistic
flow rates that would dominate disk usage with little forensic benefit. The
dashboard's alert detail panel reads features from the `alerts` collection
where they ARE preserved.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Iterable

from app.db.connection import get_db
from app.db.schema import COLL_FLOWS, COLL_FLOW_FEEDBACK

logger = logging.getLogger(__name__)


def build_flow_doc(
    identity: dict,
    flow_stats: dict,
    prediction: dict | None,
    scores: dict | None = None,
    geo: dict | None = None,
) -> dict:
    """
    Construct a compact flows-collection document from inference outputs.

    Args:
        identity:    {src_ip, src_port, dst_ip, dst_port, protocol_num,
                      protocol_name, timestamp_ms}
        flow_stats:  {duration_ms, total_packets, total_bytes, ...}
        prediction:  full Alert dict (alert.to_mongo_dict()) or None when
                     the engine didn't fire an alert.
        scores:      raw model output for this flow, present even when
                     `prediction` is None. Lets the flows collection
                     record the model's *actual* judgment on every flow
                     (binary attack prob, K-Means distance, predicted
                     class, etc.) instead of placeholder zeros. Allows
                     threshold-tuning and forensic analysis on the
                     non-alerting flows that make up the bulk of traffic.
    """
    ts_ms = int(identity.get("timestamp_ms", int(datetime.now(timezone.utc).timestamp() * 1000)))
    doc = {
        "timestamp": datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc),
        "timestamp_ms": ts_ms,
        # Wall-clock time the flow document was constructed (i.e. when it
        # finalised and reached the DB pipeline). Differs from `timestamp`
        # because NFStream holds flows for ~10s of idle_timeout before
        # emitting them, so live throughput must be measured against
        # inserted_at — not the flow's last-packet timestamp.
        "inserted_at": datetime.now(timezone.utc),
        "src_ip": identity.get("src_ip", "0.0.0.0"),
        "src_port": int(identity.get("src_port", 0)),
        "dst_ip": identity.get("dst_ip", "0.0.0.0"),
        "dst_port": int(identity.get("dst_port", 0)),
        "protocol_num": int(identity.get("protocol_num", 0)),
        "protocol_name": identity.get("protocol_name", str(identity.get("protocol_num", 0))),
        # Forensic stats
        "duration_ms": float(flow_stats.get("duration_ms", 0.0)),
        "total_packets": int(flow_stats.get("total_packets", 0)),
        "total_bytes": int(flow_stats.get("total_bytes", 0)),
        "fwd_packets": int(flow_stats.get("fwd_packets", 0)),
        "bwd_packets": int(flow_stats.get("bwd_packets", 0)),
        "syn_count": int(flow_stats.get("syn_count", 0)),
        "rst_count": int(flow_stats.get("rst_count", 0)),
        "fin_count": int(flow_stats.get("fin_count", 0)),
    }
    if prediction is not None:
        # Alert fired — use the alert's authoritative fields.
        doc.update({
            "category": prediction.get("category", "BENIGN"),
            "confidence": float(prediction.get("confidence", 0.0)),
            "binary_attack_prob": float(prediction.get("binary_attack_prob", 0.0)),
            "kmeans_distance": float(prediction.get("kmeans_distance", 0.0)),
            "is_anomaly": bool(prediction.get("is_anomaly", False)),
            "is_alert": True,
        })
    elif scores is not None:
        # Engine returned None (below threshold) but we have the real
        # scores. Persist them so the flows collection reflects the
        # model's actual output — not placeholders.
        doc.update({
            "category": scores.get("pred_class", "BENIGN"),
            "confidence": float(scores.get("confidence", 0.0)),
            "binary_attack_prob": float(scores.get("binary_attack_prob", 0.0)),
            "kmeans_distance": float(scores.get("kmeans_distance", 0.0)),
            "is_anomaly": bool(scores.get("is_anomaly", False)),
            "is_alert": False,
        })
    else:
        # Legacy path — no prediction and no scores. Fall back to a
        # neutral placeholder. Preserved for the smoke-test seeder which
        # uses classify_feature_dict() and doesn't surface scores.
        doc.update({
            "category": "BENIGN",
            "confidence": 1.0,
            "binary_attack_prob": 0.0,
            "kmeans_distance": 0.0,
            "is_anomaly": False,
            "is_alert": False,
        })

    # Geo enrichment. We pick the "remote" endpoint to plot on the map —
    # for outbound flows that's the destination; for inbound flows it's
    # the source. The processor figures out which endpoint is external
    # and packs the geo result into the `geo` arg.
    if geo is not None:
        doc.update({
            "dst_country":      geo.get("country_code"),     # ISO-3166-1 alpha-2
            "dst_country_name": geo.get("country_name"),
            "dst_city":         geo.get("city"),
            "is_internal_flow": bool(geo.get("is_internal", False)),
            "is_anycast":       bool(geo.get("is_anycast", False)),
            # IPinfo Lite augmentation — human-readable AS info that the
            # tooltips on the world-map view surface ("→ Google LLC").
            "dst_asn":          geo.get("asn"),              # e.g. "AS15169"
            "dst_as_name":      geo.get("as_name"),          # e.g. "Google LLC"
            "dst_as_domain":    geo.get("as_domain"),        # e.g. "google.com"
            # The IP we picked as the "remote" endpoint (whichever side
            # of the flow is public). Used by the world-map's arc
            # aggregation so inbound flows show under the public src,
            # not the LAN dst.
            "remote_ip":        geo.get("remote_ip"),
        })
        # GeoJSON Point — enables 2dsphere index + $geoNear queries.
        # Skipped when we have no coordinates (anycast / internal w/o
        # home pin yet / unmapped IPs) so the index stays clean.
        lat = geo.get("latitude")
        lon = geo.get("longitude")
        if lat is not None and lon is not None:
            doc["location"] = {
                "type": "Point",
                "coordinates": [float(lon), float(lat)],  # GeoJSON: lon, lat
            }
    return doc


class FlowStore:
    """Sync insert/query API over the time-series `flows` collection."""

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()
        self.coll = self.db[COLL_FLOWS]
        self.feedback_coll = self.db[COLL_FLOW_FEEDBACK]

    def insert_one(self, doc: dict) -> Any:
        return self.coll.insert_one(doc).inserted_id

    def insert_many(self, docs: Iterable[dict]) -> int:
        docs_list = list(docs)
        if not docs_list:
            return 0
        return len(self.coll.insert_many(docs_list, ordered=False).inserted_ids)

    # -------- queries --------

    def recent(self, n_seconds: int = 60, limit: int = 1000) -> list[dict]:
        """
        Most-recent flows for the dashboard.

        Filters on `inserted_at` (wall-clock at flow finalisation) rather
        than `timestamp` (the flow's last-packet time). NFStream holds
        flows for ~10 s of idle_timeout before emitting them, so a 5 s
        `timestamp` window is *always* empty even on a busy network —
        every flow's last-packet time is at least 10 s old when it
        reaches MongoDB. Bucketing by `inserted_at` lines up with the
        operator's perceived "now."
        """
        cutoff = datetime.now(timezone.utc).timestamp() - n_seconds
        cutoff_dt = datetime.fromtimestamp(cutoff, tz=timezone.utc)
        return list(
            self.coll.find({"inserted_at": {"$gte": cutoff_dt}})
            .sort("inserted_at", -1)
            .limit(limit)
        )

    def for_src_ip(
        self,
        src_ip: str,
        since_ms: int | None = None,
        until_ms: int | None = None,
        limit: int = 500,
    ) -> list[dict]:
        """Forensic query: every flow from a given source IP in a window."""
        q: dict = {"src_ip": src_ip}
        ts: dict = {}
        if since_ms is not None:
            ts["$gte"] = datetime.fromtimestamp(since_ms / 1000, tz=timezone.utc)
        if until_ms is not None:
            ts["$lte"] = datetime.fromtimestamp(until_ms / 1000, tz=timezone.utc)
        if ts:
            q["timestamp"] = ts
        return list(self.coll.find(q).sort("timestamp", 1).limit(limit))

    def benign_kmeans_distances(
        self, n_seconds: int = 600, max_samples: int = 5000,
    ) -> list[float]:
        """
        Pull recent confirmed-benign K-Means distances for the adaptive
        baseline computation. "Confirmed-benign" = category == BENIGN AND
        binary_attack_prob is low. This filters out anything the model
        even slightly suspected, so the resulting distribution genuinely
        reflects local benign traffic.
        """
        cutoff_dt = datetime.fromtimestamp(
            datetime.now(timezone.utc).timestamp() - n_seconds, tz=timezone.utc,
        )
        cur = self.coll.find(
            {
                "timestamp": {"$gte": cutoff_dt},
                "category": "BENIGN",
                "binary_attack_prob": {"$lt": 0.2},
            },
            {"kmeans_distance": 1, "_id": 0},
        ).limit(max_samples)
        return [d["kmeans_distance"] for d in cur if "kmeans_distance" in d]

    def count_recent(self, n_seconds: int = 60) -> int:
        cutoff_dt = datetime.fromtimestamp(
            datetime.now(timezone.utc).timestamp() - n_seconds, tz=timezone.utc,
        )
        return self.coll.count_documents({"timestamp": {"$gte": cutoff_dt}})

    # -------- operator feedback (per-flow) --------

    def set_feedback(
        self, flow_id, label: str, by: str = "operator", reason: str | None = None,
    ) -> bool:
        """
        Tag a per-flow record with operator feedback. label in
        {"confirmed", "false"} — used by the dashboard's flow-detail
        card so operators can mark whether the model's BENIGN call was
        right (confirmed) or wrong (false / missed attack).

        Returns True if the document was found and updated. The flow
        collection is a time-series collection; Mongo 5.0+ supports
        $set on non-metadata fields.
        """
        if label not in {"confirmed", "false"}:
            raise ValueError(f"unknown flow-feedback label: {label!r}")
        # Confirm the flow exists before recording feedback against it —
        # avoids polluting the feedback collection with orphan rows.
        doc = self.coll.find_one({"_id": flow_id}, {"_id": 1})
        if doc is None:
            return False
        self.feedback_coll.update_one(
            {"flow_id": flow_id},
            {"$set": {
                "flow_id": flow_id,
                "label": label,
                "reason": reason,
                "by": by,
                "at": datetime.now(timezone.utc),
            }},
            upsert=True,
        )
        return True

    def get_feedback(self, flow_id) -> dict | None:
        """Fetch the operator-feedback row for a single flow, if any."""
        return self.feedback_coll.find_one({"flow_id": flow_id})

    def get_feedback_map(self, flow_ids) -> dict:
        """
        Batch-fetch feedback for many flows. Returns {flow_id: feedback_doc}.
        Used by the /flows/recent endpoint to splice feedback into the
        response without an N+1 query.
        """
        ids = list(flow_ids)
        if not ids:
            return {}
        cur = self.feedback_coll.find({"flow_id": {"$in": ids}})
        return {d["flow_id"]: d for d in cur}

    def mark_alert_flows(
        self,
        src_ips: list[str],
        dst_ip: str | None = None,
        dst_port: int | None = None,
        since: datetime | None = None,
    ) -> int:
        """
        Stamp `is_alert: True` on flows that contributed to a behavioral
        alert. The behavioral detector groups flows by some shape
        (src+dst for portscan / aggressive / burst, dst for ddos) and
        fires one summary alert; without this writeback the contributing
        flow docs would still be `is_alert: false`, and queries like
        the world map's "alerts only" filter would silently miss them.

        Time-series-collection rules apply: the metaField (`src_ip`)
        must appear in the filter, so the caller passes a list of source
        IPs (single-element list for portscan / aggressive, the
        distinct-srcs list for ddos).

        Returns the number of flow docs touched.
        """
        if not src_ips:
            return 0
        q: dict = {"src_ip": {"$in": list(src_ips)}}
        if dst_ip:
            q["dst_ip"] = dst_ip
        if dst_port:
            q["dst_port"] = int(dst_port)
        if since:
            q["timestamp"] = {"$gte": since}
        try:
            res = self.coll.update_many(q, {"$set": {"is_alert": True}})
            return int(res.modified_count)
        except Exception as e:
            logger.warning("mark_alert_flows failed: %s", e)
            return 0

    def find_by_id(self, flow_id) -> dict | None:
        doc = self.coll.find_one({"_id": flow_id})
        if doc is None:
            return None
        fb = self.get_feedback(flow_id)
        if fb is not None:
            doc["feedback"] = {
                "label": fb.get("label"),
                "reason": fb.get("reason"),
                "by": fb.get("by"),
                "at": fb.get("at"),
            }
        return doc
