"""
NetGuard - dashboard aggregation pipelines.

Eight named pipelines that the React dashboard consumes (via FastAPI
endpoints, when that layer is built). Each is a real piece of analytic
work — the dashboard subscribes to *aggregations* rather than raw flows,
so the heavy lifting happens server-side in MongoDB rather than in the
browser.

Each method returns a list of result documents directly. They're
deliberately small (~15-30 lines of pipeline each) and named to map
1:1 with the dashboard panel that consumes them.

The aggregation operators we exercise — `$match`, `$group`, `$sort`,
`$limit`, `$lookup`, `$dateTrunc`, `$bucket`, `$facet`, `$project`,
`$expr`, `$addFields`, `$cond`, `$divide` — together provide ADB-course
breadth in a single file.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from app.db.connection import get_db
from app.db.schema import COLL_FLOWS, COLL_ALERTS, COLL_MODEL_RUNS

logger = logging.getLogger(__name__)


def _cutoff(seconds: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


# Countries that share an atlas polygon with one or more SARs/territories.
# When the operator clicks the polygon, they expect to drill into every
# endpoint the polygon visually covers — not just the codes that exactly
# match. The 110m Natural Earth atlas we ship doesn't draw boundaries for
# HK or MO, so flows to those land inside the CN polygon on the map but
# carry their own ISO codes in MaxMind. Expanding CN → {CN, HK, MO} at
# filter time fixes the "I clicked China but Hong Kong arcs disappeared"
# confusion while still letting the sidebar select HK on its own.
COUNTRY_GROUPS: dict[str, list[str]] = {
    "CN": ["CN", "HK", "MO"],
}


def _country_match(country: str | None):
    """Return a Mongo match clause for a country click. Expands grouped
    parents (CN) to their member codes; otherwise an equality match."""
    if not country:
        return None
    members = COUNTRY_GROUPS.get(country)
    if members:
        return {"$in": members}
    return country


class DashboardAggregations:
    """
    Sync aggregation API. Each method returns a list of dicts ready to
    JSON-serialise for the API layer.
    """

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    # -----------------------------------------------------------------------
    # 1. Top N source IPs by alert count (rolling window)
    # -----------------------------------------------------------------------
    def top_source_ips(self, n_seconds: int = 300, limit: int = 10) -> list[dict]:
        """
        Operators: "who's making the most noise on my network right now?"
        Returns: [{src_ip, count, categories: [...], severity_max}, ...]
        """
        pipeline = [
            {"$match": {"timestamp": {"$gte": _cutoff(n_seconds)}}},
            {"$group": {
                "_id": "$src_ip",
                "count": {"$sum": 1},
                "categories": {"$addToSet": "$category"},
                "severities": {"$addToSet": "$severity"},
                "last_seen": {"$max": "$timestamp"},
            }},
            {"$sort": {"count": -1}},
            {"$limit": limit},
            {"$project": {
                "src_ip": "$_id", "count": 1,
                "categories": 1, "severities": 1, "last_seen": 1,
                "_id": 0,
            }},
        ]
        return list(self.db[COLL_ALERTS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 2. Attack category distribution
    # -----------------------------------------------------------------------
    def category_distribution(self, n_seconds: int = 3600) -> list[dict]:
        """
        Pie/bar chart data: how many alerts per category in the window.
        """
        pipeline = [
            {"$match": {"timestamp": {"$gte": _cutoff(n_seconds)}}},
            {"$group": {
                "_id": "$category",
                "count": {"$sum": 1},
                "avg_confidence": {"$avg": "$confidence"},
                "high_severity": {
                    "$sum": {"$cond": [
                        {"$in": ["$severity", ["HIGH", "CRITICAL"]]}, 1, 0,
                    ]},
                },
            }},
            {"$sort": {"count": -1}},
            {"$project": {
                "category": "$_id", "count": 1,
                "avg_confidence": {"$round": ["$avg_confidence", 4]},
                "high_severity": 1, "_id": 0,
            }},
        ]
        return list(self.db[COLL_ALERTS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 3. Time-bucketed alert rate
    # -----------------------------------------------------------------------
    def alert_rate_buckets(
        self, n_seconds: int = 3600, bucket_seconds: int = 60,
    ) -> list[dict]:
        """
        Time-series chart of alert rate. Buckets the window by N seconds.
        Uses $dateTrunc — Mongo 5+ feature, the proper way to bucket time
        in a time-aware way.
        """
        pipeline = [
            {"$match": {"timestamp": {"$gte": _cutoff(n_seconds)}}},
            {"$group": {
                "_id": {
                    "$dateTrunc": {
                        "date": "$timestamp",
                        "unit": "second",
                        "binSize": bucket_seconds,
                    },
                },
                "alert_count": {"$sum": 1},
                "critical_count": {
                    "$sum": {"$cond": [{"$eq": ["$severity", "CRITICAL"]}, 1, 0]},
                },
                "high_count": {
                    "$sum": {"$cond": [{"$eq": ["$severity", "HIGH"]}, 1, 0]},
                },
            }},
            {"$sort": {"_id": 1}},
            {"$project": {
                "bucket_start": "$_id", "alert_count": 1,
                "critical_count": 1, "high_count": 1, "_id": 0,
            }},
        ]
        return list(self.db[COLL_ALERTS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 4. Forensic timeline for one IP — flows + alerts joined
    # -----------------------------------------------------------------------
    def ip_forensic_timeline(
        self, src_ip: str, n_seconds: int = 3600, limit: int = 200,
    ) -> list[dict]:
        """
        "Show me everything involving this IP, sorted by time, with each
        flow annotated by whether it became an alert and what the alert
        said." Matches the IP as either source OR destination so the
        world-map's arc-click (dst-side IPs) lands on real data.

        Cross-collection $lookup from flows to alerts on the same IP +
        timestamp.
        """
        pipeline = [
            {"$match": {
                "$or": [{"src_ip": src_ip}, {"dst_ip": src_ip}],
                "timestamp": {"$gte": _cutoff(n_seconds)},
            }},
            {"$sort": {"timestamp": 1}},
            {"$limit": limit},
            # Join with alerts on (src_ip OR dst_ip == query IP) + same
            # timestamp_ms. The flow's role (source vs destination) is
            # surfaced in `direction` so the forensics view can label it.
            {"$lookup": {
                "from": COLL_ALERTS,
                "let": {"flow_ts_ms": "$timestamp_ms", "ip": src_ip},
                "pipeline": [
                    {"$match": {"$expr": {"$and": [
                        {"$or": [
                            {"$eq": ["$src_ip", "$$ip"]},
                            {"$eq": ["$dst_ip", "$$ip"]},
                        ]},
                        {"$eq": ["$timestamp_ms", "$$flow_ts_ms"]},
                    ]}}},
                    {"$project": {"category": 1, "severity": 1,
                                  "decision_signal": 1, "confidence": 1,
                                  "mitre_technique_id": 1, "_id": 0}},
                ],
                "as": "alert_match",
            }},
            {"$addFields": {
                "alert": {"$arrayElemAt": ["$alert_match", 0]},
                "direction": {"$cond": [
                    {"$eq": ["$src_ip", src_ip]}, "outbound", "inbound",
                ]},
            }},
            # Keep `_id` so the dashboard can open per-flow detail
            # (Confirmed / False feedback API needs the flow id).
            {"$project": {"alert_match": 0}},
        ]
        return list(self.db[COLL_FLOWS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 5. Anomaly distribution over time ($bucket / $facet)
    # -----------------------------------------------------------------------
    def anomaly_heatmap(self, n_seconds: int = 3600) -> list[dict]:
        """
        Distribution of K-Means distance values across recent flows,
        bucketed for a heatmap visualisation. Uses $bucket — a more
        explicit binning operator than $group + $dateTrunc, useful when
        the bin boundaries matter (we anchor at known thresholds).
        """
        # The bucket boundaries align with our trained anomaly thresholds.
        # Numbers in the buckets give the dashboard a sense of how much
        # of the live distribution sits in each band.
        pipeline = [
            {"$match": {"timestamp": {"$gte": _cutoff(n_seconds)}}},
            {"$bucket": {
                "groupBy": "$kmeans_distance",
                "boundaries": [0, 1, 3, 5, 7, 10, 15, 30, 1e9],
                "default": "out_of_range",
                "output": {
                    "count": {"$sum": 1},
                    "categories": {"$addToSet": "$category"},
                    "min_dist": {"$min": "$kmeans_distance"},
                    "max_dist": {"$max": "$kmeans_distance"},
                },
            }},
        ]
        return list(self.db[COLL_FLOWS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 5b. Live throughput — pps, Mbps, flows/sec over a short window
    # -----------------------------------------------------------------------
    def throughput(self, n_seconds: int = 15) -> dict:
        """
        Live network throughput from the flows collection. Powers the
        dashboard's "alive / what's actually happening" metrics strip.
        Returns:
            flows, packets, bytes seen in the last N seconds + per-second rates.

        Filters on `inserted_at` (wall-clock at flow finalisation) rather
        than `timestamp` (the flow's last-packet time). NFStream holds
        flows for ~10 s of idle_timeout before emitting, so a flow seen
        "right now" by the DB has a `timestamp` that's already 10+ s old.
        """
        cutoff = _cutoff(n_seconds)
        pipeline = [
            {"$match": {"inserted_at": {"$gte": cutoff}}},
            {"$group": {
                "_id": None,
                "flows": {"$sum": 1},
                "packets": {"$sum": "$total_packets"},
                "bytes": {"$sum": "$total_bytes"},
                "alerts": {"$sum": {"$cond": [{"$eq": ["$is_alert", True]}, 1, 0]}},
            }},
        ]
        result = list(self.db[COLL_FLOWS].aggregate(pipeline))
        empty = {
            "n_seconds": n_seconds,
            "flows": 0, "packets": 0, "bytes": 0, "alerts": 0,
            "fps": 0.0, "pps": 0.0, "bps": 0.0,
        }
        if not result:
            return empty
        r = result[0]
        f = int(r.get("flows") or 0)
        p = int(r.get("packets") or 0)
        b = int(r.get("bytes") or 0)
        return {
            "n_seconds": n_seconds,
            "flows": f,
            "packets": p,
            "bytes": b,
            "alerts": int(r.get("alerts") or 0),
            "fps": round(f / n_seconds, 2),
            "pps": round(p / n_seconds, 1),
            "bps": round(b / n_seconds, 1),
        }

    # -----------------------------------------------------------------------
    # 5c. Throughput time series — per-second buckets for KPI sparklines
    # -----------------------------------------------------------------------
    def throughput_series(
        self, n_seconds: int = 60, bucket_seconds: int = 1,
    ) -> list[dict]:
        """
        Per-bucket flow counts / packet counts / byte counts for the last
        N seconds, used to draw KPI sparklines. Buckets by `inserted_at`
        so each bin reflects flows that landed in MongoDB during that
        wall-clock interval.
        """
        cutoff = _cutoff(n_seconds)
        pipeline = [
            {"$match": {"inserted_at": {"$gte": cutoff}}},
            {"$group": {
                "_id": {
                    "$dateTrunc": {
                        "date": "$inserted_at",
                        "unit": "second",
                        "binSize": bucket_seconds,
                    },
                },
                "flows": {"$sum": 1},
                "packets": {"$sum": "$total_packets"},
                "bytes": {"$sum": "$total_bytes"},
            }},
            {"$sort": {"_id": 1}},
            {"$project": {
                "bucket_start": "$_id",
                "flows": 1, "packets": 1, "bytes": 1,
                "fps": {"$divide": ["$flows",   bucket_seconds]},
                "pps": {"$divide": ["$packets", bucket_seconds]},
                "bps": {"$divide": ["$bytes",   bucket_seconds]},
                "_id": 0,
            }},
        ]
        return list(self.db[COLL_FLOWS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 6. Per-port attack pressure ($facet — multiple aggregations in one pipeline)
    # -----------------------------------------------------------------------
    def port_pressure(self, n_seconds: int = 1800) -> dict:
        """
        Two views of the same data in one round-trip: top targeted dst_ports
        AND top abusing src_ports. Demonstrates $facet, which runs sub-
        pipelines in parallel against the same input set.
        """
        pipeline = [
            {"$match": {"timestamp": {"$gte": _cutoff(n_seconds)}}},
            {"$facet": {
                "top_dst_ports": [
                    {"$group": {"_id": "$dst_port", "alerts": {"$sum": 1},
                                "categories": {"$addToSet": "$category"}}},
                    {"$sort": {"alerts": -1}}, {"$limit": 10},
                    {"$project": {"port": "$_id", "alerts": 1,
                                  "categories": 1, "_id": 0}},
                ],
                "top_src_ports": [
                    {"$group": {"_id": "$src_port", "alerts": {"$sum": 1}}},
                    {"$sort": {"alerts": -1}}, {"$limit": 10},
                    {"$project": {"port": "$_id", "alerts": 1, "_id": 0}},
                ],
            }},
        ]
        result = list(self.db[COLL_ALERTS].aggregate(pipeline))
        return result[0] if result else {"top_dst_ports": [], "top_src_ports": []}

    # -----------------------------------------------------------------------
    # 7. Operator-feedback summary (TP/FP rates per category)
    # -----------------------------------------------------------------------
    def feedback_summary(self) -> list[dict]:
        """
        Per-category counts of TP / FP / unreviewed alerts, plus a
        precision estimate from the operator's labels. Drives the "stale
        category" warning on the dashboard.
        """
        pipeline = [
            {"$group": {
                "_id": "$category",
                "total": {"$sum": 1},
                "true_positives": {"$sum": {"$cond": [
                    {"$eq": ["$feedback.label", "true_positive"]}, 1, 0,
                ]}},
                "false_positives": {"$sum": {"$cond": [
                    {"$eq": ["$feedback.label", "false_positive"]}, 1, 0,
                ]}},
                "needs_review": {"$sum": {"$cond": [
                    {"$eq": ["$feedback.label", "needs_review"]}, 1, 0,
                ]}},
                "unreviewed": {"$sum": {"$cond": [
                    {"$eq": ["$feedback", None]}, 1, 0,
                ]}},
            }},
            {"$addFields": {
                "reviewed": {"$add": ["$true_positives", "$false_positives"]},
                "operator_precision": {
                    "$cond": [
                        {"$gt": [{"$add": ["$true_positives",
                                           "$false_positives"]}, 0]},
                        {"$divide": [
                            "$true_positives",
                            {"$add": ["$true_positives", "$false_positives"]},
                        ]},
                        None,
                    ],
                },
            }},
            {"$project": {
                "category": "$_id", "total": 1, "true_positives": 1,
                "false_positives": 1, "needs_review": 1, "unreviewed": 1,
                "reviewed": 1,
                "operator_precision": {
                    "$round": [{"$ifNull": ["$operator_precision", 0]}, 4],
                },
                "_id": 0,
            }},
            {"$sort": {"total": -1}},
        ]
        return list(self.db[COLL_ALERTS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 8. Mean confidence by category over time
    # -----------------------------------------------------------------------
    def confidence_trend(
        self, n_seconds: int = 3600, bucket_seconds: int = 300,
    ) -> list[dict]:
        """
        How is the model's average confidence per category drifting? A
        confidence drop is an early warning that the model is going stale
        on this network's traffic.
        """
        pipeline = [
            {"$match": {"timestamp": {"$gte": _cutoff(n_seconds)}}},
            {"$group": {
                "_id": {
                    "category": "$category",
                    "bucket": {
                        "$dateTrunc": {
                            "date": "$timestamp",
                            "unit": "second",
                            "binSize": bucket_seconds,
                        },
                    },
                },
                "mean_confidence": {"$avg": "$confidence"},
                "count": {"$sum": 1},
            }},
            {"$project": {
                "category": "$_id.category",
                "bucket_start": "$_id.bucket",
                "mean_confidence": {"$round": ["$mean_confidence", 4]},
                "count": 1, "_id": 0,
            }},
            {"$sort": {"bucket_start": 1, "category": 1}},
        ]
        return list(self.db[COLL_ALERTS].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 9. Geo: country-level traffic distribution (powers the world map)
    # -----------------------------------------------------------------------
    def geo_distribution(
        self, n_seconds: int = 900, alerts_only: bool = False,
        direction: str = "all",
    ) -> list[dict]:
        """
        Per-country aggregate for the world-map view.

        When `alerts_only` is true, we aggregate against the ALERTS
        collection instead of FLOWS — that collection now carries the
        same geo fields (added at insert time by `alert_to_doc`) and
        gives us 1:1 mapping to alerts including the behavioral ones
        Layer 3 produces without touching the flow docs.

        `direction` filters by the relationship between remote_ip and
        src_ip / dst_ip:
          * "all":      no filter
          * "inbound":  remote → home  (remote_ip == src_ip)
          * "outbound": home  → remote (remote_ip == dst_ip)
        """
        source_coll = COLL_ALERTS if alerts_only else COLL_FLOWS
        match: dict = {
            "timestamp": {"$gte": _cutoff(n_seconds)},
            "dst_country": {"$ne": None},
            "is_internal_flow": {"$ne": True},
        }
        # Direction filter using $expr because we compare two fields
        # on the same document. Works on both flows and alerts since
        # both now carry remote_ip + src_ip + dst_ip.
        if direction == "inbound":
            match["$expr"] = {"$eq": ["$src_ip", "$remote_ip"]}
        elif direction == "outbound":
            match["$expr"] = {"$eq": ["$dst_ip", "$remote_ip"]}

        # `total_bytes` lives at the top level on flow docs but is
        # nested under `flow_stats.total_bytes` on alert docs. We
        # branch to the right expression so both modes report bytes.
        bytes_expr = (
            {"$ifNull": ["$flow_stats.total_bytes", 0]}
            if alerts_only
            else "$total_bytes"
        )

        pipeline = [
            {"$match": match},
            {"$group": {
                "_id": "$dst_country",
                "country_name": {"$first": "$dst_country_name"},
                "count":         {"$sum": 1},
                "alert_count":   {"$sum": {"$cond": ["$is_alert", 1, 0]}} if not alerts_only else {"$sum": 1},
                "anomaly_count": {"$sum": {"$cond": ["$is_anomaly", 1, 0]}},
                # Per-direction byte counts power the tooltip. Falls
                # back to 0 when remote_ip is missing.
                "inbound_bytes":  {"$sum": {
                    "$cond": [{"$eq": ["$src_ip", "$remote_ip"]}, bytes_expr, 0],
                }},
                "outbound_bytes": {"$sum": {
                    "$cond": [{"$eq": ["$dst_ip", "$remote_ip"]}, bytes_expr, 0],
                }},
                "latitude":      {"$avg": {"$arrayElemAt": ["$location.coordinates", 1]}},
                "longitude":     {"$avg": {"$arrayElemAt": ["$location.coordinates", 0]}},
                "last_seen":     {"$max": "$timestamp"},
            }},
            {"$project": {
                "country":       "$_id",
                "country_name":  1,
                "count":         1,
                "alert_count":   1,
                "anomaly_count": 1,
                "inbound_bytes":  1,
                "outbound_bytes": 1,
                "latitude":      {"$round": ["$latitude", 4]},
                "longitude":     {"$round": ["$longitude", 4]},
                "last_seen":     1,
                "_id":           0,
            }},
            {"$sort": {"count": -1}},
        ]
        return list(self.db[source_coll].aggregate(pipeline))

    # -----------------------------------------------------------------------
    # 10. Geo: top arcs (most recent connections to plot lines on the map)
    # -----------------------------------------------------------------------
    def geo_arcs(
        self, n_seconds: int = 300, limit: int = 250, alerts_only: bool = False,
        direction: str = "all", q: str | None = None,
    ) -> list[dict]:
        """
        Top-N remote endpoints to draw arcs from the operator's home
        pin to. We promise *fairness*:

          1. Every country with traffic gets at least one arc.
          2. After that, remaining slots up to `limit` are filled with
             the highest-volume IPs globally.

        Without (1), heavy-CDN countries (US, IE, NL) would eat the
        entire 250-slot pool and small countries would appear shaded
        but unconnected. Without (2) the map would show 150 single-
        line wisps even from countries that talk a lot.

        Implementation: pull a wider pool from the aggregation, then
        do the fairness pick in Python.
        """
        return self._geo_arcs_fair(
            n_seconds=n_seconds, limit=limit,
            alerts_only=alerts_only, direction=direction,
            country_filter=None, q=q,
        )

    def geo_arcs_by_country(
        self, country: str, n_seconds: int = 300, limit: int = 250,
        alerts_only: bool = False, direction: str = "all",
        q: str | None = None,
    ) -> list[dict]:
        """
        Drill-down: every remote endpoint inside one country, ranked
        by flow count. Used when the user clicks a country and wants
        to see all of its endpoints, not just the one that made the
        global top-N pool.
        """
        return self._geo_arcs_fair(
            n_seconds=n_seconds, limit=limit,
            alerts_only=alerts_only, direction=direction,
            country_filter=country, fair=False, q=q,
        )

    def _geo_arcs_fair(
        self, n_seconds, limit, alerts_only, direction,
        country_filter=None, fair=True, q=None,
    ) -> list[dict]:
        source_coll = COLL_ALERTS if alerts_only else COLL_FLOWS
        bytes_expr = (
            {"$ifNull": ["$flow_stats.total_bytes", 0]}
            if alerts_only
            else "$total_bytes"
        )

        match: dict = {
            "timestamp":        {"$gte": _cutoff(n_seconds)},
            "is_internal_flow": {"$ne": True},
            "remote_ip":        {"$exists": True, "$ne": None},
        }
        if direction == "inbound":
            match["$expr"] = {"$eq": ["$src_ip", "$remote_ip"]}
        elif direction == "outbound":
            match["$expr"] = {"$eq": ["$dst_ip", "$remote_ip"]}
        cm = _country_match(country_filter)
        if cm is not None:
            match["dst_country"] = cm

        # Server-side search. The client used to filter the loaded
        # pool, which silently hid matches when the pool was capped at
        # 250 by count. Filtering at $match means a search for "amazon"
        # against a Cloudflare-heavy network still surfaces every AWS
        # endpoint that actually exists in the window.
        # Query shapes:
        #   - digits + dots only ("142", "8.8.")  → IP prefix match
        #   - everything else                     → case-insensitive
        #     substring across IP, ASN, AS-name, country, country
        #     name, city
        # Searching also disables the fairness pass since the user
        # explicitly asked for "things matching X", not "a sample
        # across countries."
        searching = bool(q and q.strip())
        if searching:
            qs = q.strip()
            esc = re.escape(qs)
            if re.match(r"^[\d.]+$", qs):
                match["remote_ip"] = {"$regex": f"^{esc}"}
            else:
                match["$or"] = [
                    {"remote_ip":        {"$regex": esc, "$options": "i"}},
                    {"dst_ip":           {"$regex": esc, "$options": "i"}},
                    {"dst_asn":          {"$regex": esc, "$options": "i"}},
                    {"dst_as_name":      {"$regex": esc, "$options": "i"}},
                    {"dst_country":      {"$regex": esc, "$options": "i"}},
                    {"dst_country_name": {"$regex": esc, "$options": "i"}},
                    {"dst_city":         {"$regex": esc, "$options": "i"}},
                ]
            # Search results should show every match (up to a sane
            # cap), not just one per country.
            fair = False

        # Sort: in alerts_only mode lean on recency since alert volume
        # is naturally small. In all-flows mode rank by count.
        sort_after_group = (
            {"last_seen": -1}
            if alerts_only
            else {"count": -1, "last_seen": -1}
        )

        # Internal pool size for the non-fair path. Fair mode uses a
        # $facet trick below to get both "top by count" AND "top-1 per
        # country" out of a single $group pass, so it doesn't need an
        # inflated cap.
        internal_limit = limit

        # Shared front of the pipeline. The earlier shape pre-sorted
        # ALL matched flows by timestamp so that $first inside $group
        # would land on the most-recent one for fields like
        # last_seen / last_category. On a 24h window that meant
        # sorting 120k+ docs in memory before grouping — multi-second
        # latency. The new shape avoids the global sort by using
        # per-group accumulators:
        #   $max for last_seen
        #   $top for last_category (Mongo 5.2+, picks the value of
        #        $category from the doc with the highest timestamp
        #        without touching docs in other groups)
        # Country / city / ASN / location etc. are IP-level properties
        # that don't vary between flows of the same remote_ip, so
        # $first without a sort is correct and cheap.
        front_stages: list = [
            {"$match": match},
            {"$group": {
                "_id":            "$remote_ip",
                "country":        {"$first": "$dst_country"},
                "country_name":   {"$first": "$dst_country_name"},
                "city":           {"$first": "$dst_city"},
                "asn":            {"$first": "$dst_asn"},
                "as_name":        {"$first": "$dst_as_name"},
                "as_domain":      {"$first": "$dst_as_domain"},
                "latitude":       {"$first": {"$arrayElemAt": ["$location.coordinates", 1]}},
                "longitude":      {"$first": {"$arrayElemAt": ["$location.coordinates", 0]}},
                "count":          {"$sum": 1},
                "alert_count":    ({"$sum": 1} if alerts_only
                                   else {"$sum": {"$cond": ["$is_alert", 1, 0]}}),
                "last_seen":      {"$max": "$timestamp"},
                "last_category":  {"$top": {
                    "sortBy": {"timestamp": -1},
                    "output": "$category",
                }},
                "total_bytes":    {"$sum": bytes_expr},
            }},
            # Derive last_is_alert from alert_count so we don't need
            # another $top accumulator just for the boolean.
            {"$addFields": {"last_is_alert": {"$gt": ["$alert_count", 0]}}},
            {"$sort": sort_after_group},
        ]
        project_stage = {"$project": {
            "dst_ip":        "$_id",
            "country":       1, "country_name": 1, "city": 1,
            "asn":           1, "as_name": 1, "as_domain": 1,
            "latitude":      1, "longitude": 1,
            "count":         1, "alert_count": 1,
            "total_bytes":   1,
            "last_seen":     1,
            "last_category": 1, "last_is_alert": 1,
            "_id":           0,
        }}

        if not fair:
            pipeline = front_stages + [{"$limit": internal_limit}, project_stage]
            return list(self.db[source_coll].aggregate(pipeline))[:limit]

        # Fair mode: branch the grouped + sorted result two ways via
        # $facet. One branch keeps the top-`limit` rows by count, the
        # other reduces to one row per country (since the input was
        # sorted by count desc, $first inside the country group is
        # the top-1 IP for that country). Then we merge in Python so
        # every country with traffic gets an arc AND high-volume
        # countries still get multiple.
        pipeline = front_stages + [
            {"$facet": {
                "top_by_count": [
                    {"$limit": limit},
                    project_stage,
                ],
                "top_per_country": [
                    {"$match": {"country": {"$ne": None}}},
                    {"$group": {
                        "_id":  "$country",
                        "row":  {"$first": "$$ROOT"},
                    }},
                    {"$replaceRoot": {"newRoot": "$row"}},
                    project_stage,
                ],
            }},
        ]
        facet_result = list(self.db[source_coll].aggregate(pipeline))
        if not facet_result:
            return []
        top_by_count    = facet_result[0].get("top_by_count") or []
        top_per_country = facet_result[0].get("top_per_country") or []

        # Merge: every per-country seed goes in; top-by-count fills
        # remaining slots up to `limit`, skipping IPs we already have.
        seen_ips: set = {r["dst_ip"] for r in top_per_country if r.get("dst_ip")}
        if len(top_per_country) >= limit:
            top_per_country.sort(key=lambda r: r.get("count", 0), reverse=True)
            return top_per_country[:limit]
        remaining_budget = limit - len(top_per_country)
        rest = [r for r in top_by_count if r.get("dst_ip") not in seen_ips]
        final = top_per_country + rest[:remaining_budget]
        final.sort(key=lambda r: r.get("count", 0), reverse=True)
        return final

    # -----------------------------------------------------------------------
    # 11.5 Per-IP traffic summary (powers the IP-details modal)
    # -----------------------------------------------------------------------
    def ip_traffic_summary(self, ip: str, n_seconds: int = 86400) -> dict:
        """
        Aggregate operational stats for a single IP — the
        "your traffic to this IP" panel of the details modal.
        Matches the IP as either source or destination.

        Returns:
            {
                flows:        int,
                alerts:       int,
                anomalies:    int,
                total_bytes:  int,
                total_packets:int,
                first_seen:   datetime,
                last_seen:    datetime,
                top_ports:    [{ port: int, flow_count: int }, ... up to 5],
                top_categories: [{ category: str, count: int }, ...],
                outbound_flows: int,   # ip was the src
                inbound_flows:  int,   # ip was the dst
            }
        """
        cutoff = _cutoff(n_seconds)
        pipeline = [
            {"$match": {
                "$or": [{"src_ip": ip}, {"dst_ip": ip}],
                "timestamp": {"$gte": cutoff},
            }},
            {"$facet": {
                "totals": [
                    {"$group": {
                        "_id": None,
                        "flows":         {"$sum": 1},
                        "alerts":        {"$sum": {"$cond": ["$is_alert", 1, 0]}},
                        "anomalies":     {"$sum": {"$cond": ["$is_anomaly", 1, 0]}},
                        "total_bytes":   {"$sum": "$total_bytes"},
                        "total_packets": {"$sum": "$total_packets"},
                        "first_seen":    {"$min": "$timestamp"},
                        "last_seen":     {"$max": "$timestamp"},
                        "outbound":      {"$sum": {"$cond": [{"$eq": ["$src_ip", ip]}, 1, 0]}},
                        "inbound":       {"$sum": {"$cond": [{"$eq": ["$dst_ip", ip]}, 1, 0]}},
                    }},
                ],
                # Top destination ports — useful both when the IP is a
                # client (which services it talks to) and when it's a
                # server (which services it serves).
                "top_ports": [
                    {"$group": {
                        "_id": {
                            "$cond": [
                                {"$eq": ["$src_ip", ip]}, "$dst_port", "$src_port",
                            ],
                        },
                        "flow_count": {"$sum": 1},
                    }},
                    {"$match": {"_id": {"$ne": 0}}},
                    {"$sort": {"flow_count": -1}},
                    {"$limit": 5},
                    {"$project": {"port": "$_id", "flow_count": 1, "_id": 0}},
                ],
                "top_categories": [
                    {"$group": {
                        "_id": "$category",
                        "count": {"$sum": 1},
                    }},
                    {"$sort": {"count": -1}},
                    {"$limit": 6},
                    {"$project": {"category": "$_id", "count": 1, "_id": 0}},
                ],
            }},
        ]
        rows = list(self.db[COLL_FLOWS].aggregate(pipeline))
        if not rows:
            return {"flows": 0, "alerts": 0, "anomalies": 0,
                    "total_bytes": 0, "total_packets": 0,
                    "outbound_flows": 0, "inbound_flows": 0,
                    "first_seen": None, "last_seen": None,
                    "top_ports": [], "top_categories": []}
        r = rows[0]
        totals = (r.get("totals") or [{}])[0] if r.get("totals") else {}
        return {
            "flows":         int(totals.get("flows", 0)),
            "alerts":        int(totals.get("alerts", 0)),
            "anomalies":     int(totals.get("anomalies", 0)),
            "total_bytes":   int(totals.get("total_bytes", 0)),
            "total_packets": int(totals.get("total_packets", 0)),
            "first_seen":    totals.get("first_seen"),
            "last_seen":     totals.get("last_seen"),
            "outbound_flows": int(totals.get("outbound", 0)),
            "inbound_flows":  int(totals.get("inbound", 0)),
            "top_ports":     r.get("top_ports") or [],
            "top_categories":r.get("top_categories") or [],
        }

    # -----------------------------------------------------------------------
    # 11.7 Global max bytes-per-IP for the world-map byte scrubber
    # -----------------------------------------------------------------------
    def max_bytes_per_ip(
        self, n_seconds: int = 900, alerts_only: bool = False,
        direction: str = "all", q: str | None = None,
        country: str | None = None,
    ) -> int:
        """
        Highest total_bytes value for a single remote IP in the window,
        ignoring the geo_arcs top-N cap. The world-map byte scrubber
        uses this as its upper bound so the slider's right end means
        "the heaviest IP that actually exists in this window", not
        "the heaviest IP that happened to make the loaded pool by
        count." Filters mirror geo_arcs so the scrubber's scale tracks
        the same window / direction / alerts / search / country
        context.
        """
        source_coll = COLL_ALERTS if alerts_only else COLL_FLOWS
        bytes_expr = (
            {"$ifNull": ["$flow_stats.total_bytes", 0]}
            if alerts_only
            else "$total_bytes"
        )
        match: dict = {
            "timestamp":        {"$gte": _cutoff(n_seconds)},
            "is_internal_flow": {"$ne": True},
            "remote_ip":        {"$exists": True, "$ne": None},
        }
        if direction == "inbound":
            match["$expr"] = {"$eq": ["$src_ip", "$remote_ip"]}
        elif direction == "outbound":
            match["$expr"] = {"$eq": ["$dst_ip", "$remote_ip"]}
        cm = _country_match(country)
        if cm is not None:
            match["dst_country"] = cm
        if q and q.strip():
            qs = q.strip()
            esc = re.escape(qs)
            if re.match(r"^[\d.]+$", qs):
                match["remote_ip"] = {"$regex": f"^{esc}"}
            else:
                match["$or"] = [
                    {"remote_ip":        {"$regex": esc, "$options": "i"}},
                    {"dst_ip":           {"$regex": esc, "$options": "i"}},
                    {"dst_asn":          {"$regex": esc, "$options": "i"}},
                    {"dst_as_name":      {"$regex": esc, "$options": "i"}},
                    {"dst_country":      {"$regex": esc, "$options": "i"}},
                    {"dst_country_name": {"$regex": esc, "$options": "i"}},
                    {"dst_city":         {"$regex": esc, "$options": "i"}},
                ]
        pipeline = [
            {"$match": match},
            {"$group": {"_id": "$remote_ip", "total_bytes": {"$sum": bytes_expr}}},
            {"$sort":  {"total_bytes": -1}},
            {"$limit": 1},
        ]
        rows = list(self.db[source_coll].aggregate(pipeline))
        return int(rows[0].get("total_bytes", 0)) if rows else 0

    # -----------------------------------------------------------------------
    # 11. Internal-flow counter (for the map sidebar)
    # -----------------------------------------------------------------------
    def internal_traffic_summary(self, n_seconds: int = 900) -> dict:
        """
        How much of the recent traffic was internal (LAN). The map can't
        plot RFC1918 IPs at their real location, so the dashboard
        renders a counter in the sidebar: "N internal flows / M alerts".
        """
        pipeline = [
            {"$match": {
                "timestamp": {"$gte": _cutoff(n_seconds)},
                "is_internal_flow": True,
            }},
            {"$group": {
                "_id": None,
                "flows":   {"$sum": 1},
                "alerts":  {"$sum": {"$cond": ["$is_alert", 1, 0]}},
            }},
        ]
        rows = list(self.db[COLL_FLOWS].aggregate(pipeline))
        if not rows:
            return {"flows": 0, "alerts": 0}
        r = rows[0]
        return {"flows": int(r.get("flows", 0)), "alerts": int(r.get("alerts", 0))}
