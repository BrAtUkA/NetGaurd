"""
NetGuard - MongoDB schema bootstrap.

Single source of truth for collection names, options, TTLs, and indexes.
Idempotent: safe to call `bootstrap()` repeatedly; it skips collections
that already exist with their options and adds missing indexes only.

Collection design rationale:

  flows (time-series collection):
      Records every flow that runs through inference, regardless of alert
      status. Used for forensic timeline reconstruction ("everything this
      IP did in the last hour"), the adaptive K-Means baseline, and
      operator-driven analytics.

      Native time-series collection (Mongo 5+) gives us:
        * Automatic columnar compression (~5-10x smaller than a normal collection)
        * Optimised range queries on `timestamp_ms`
        * Automatic bucketing by `src_ip` (the metaField) for IP-grouped queries
        * TTL on the time field for bounded retention

      We deliberately DO NOT store the full 69-feature vector in flows.
      At realistic flow rates (1000+/sec) that would push tens of GB/day
      with little forensic benefit — the model already made its decision
      from those features. We store the prediction + 5-tuple + key stats.

  alerts (regular collection):
      Only flows that triggered. Smaller volume, longer retention (7d default).
      Carries the full Alert dataclass payload: confidence, multiclass_probs,
      MITRE mapping, plus an operator-mutable `feedback` sub-document.
      Watched by a change stream for real-time WebSocket push.

  model_runs (regular collection):
      Registry of every trained model — Track A, B, C, plus Optuna trial
      summaries. One document per (track, trained_at). Lets the dashboard
      and the report compare model versions without rerunning anything.

  local_baseline (regular collection, singleton-ish):
      Adaptive K-Means thresholds. A scheduled aggregation rewrites the
      `kmeans_anomaly` document with current-environment p95/p99 distances.
      The InferenceEngine reads this at startup (and optionally refreshes)
      to use *local* anomaly thresholds instead of the lab-trained ones.
      This is the load-bearing-for-ML role of MongoDB.
"""

from __future__ import annotations

import logging
from typing import Any

from app.db.connection import get_db

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Collection names
# ---------------------------------------------------------------------------

COLL_FLOWS = "flows"
COLL_ALERTS = "alerts"
COLL_MODEL_RUNS = "model_runs"
COLL_BASELINE = "local_baseline"
# Operator feedback on individual flow records. Stored OUT of the
# flows time-series collection because MongoDB rejects partial updates
# on time-series collections — you can only filter on the metaField
# (src_ip), not _id, so per-document updates aren't possible. This
# satellite collection is keyed by the flow's _id.
COLL_FLOW_FEEDBACK = "flow_feedback"
# Persistent cache of IPinfo API responses. Without this the in-process
# LRU resets on every backend restart, forcing a fresh wave of API
# calls and slow first-load on the World map. Documents are keyed by
# IP and re-validated after IPINFO_CACHE_TTL.
COLL_IPINFO_CACHE = "ipinfo_cache"


# ---------------------------------------------------------------------------
# Retention
# ---------------------------------------------------------------------------

TTL_FLOWS_SECONDS = 24 * 60 * 60        # 24 hours
TTL_ALERTS_SECONDS = 7 * 24 * 60 * 60   # 7 days


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

def bootstrap(db=None) -> dict:
    """
    Create collections (if missing) with their proper options + install
    indexes. Idempotent. Returns a summary dict for logging / smoke test.
    """
    if db is None:
        db = get_db()

    summary: dict[str, Any] = {
        "created_collections": [],
        "existing_collections": [],
        "indexes_created": [],
    }

    existing = set(db.list_collection_names())

    # -----------------------------------------------------------------------
    # flows — time-series collection
    # -----------------------------------------------------------------------
    if COLL_FLOWS not in existing:
        db.create_collection(
            COLL_FLOWS,
            timeseries={
                "timeField": "timestamp",     # BSON Date for the time-series engine
                "metaField": "src_ip",        # group by source IP
                "granularity": "seconds",     # tune for sub-second flow arrival
            },
            expireAfterSeconds=TTL_FLOWS_SECONDS,
        )
        summary["created_collections"].append(f"{COLL_FLOWS} (time-series, TTL={TTL_FLOWS_SECONDS}s)")
        logger.info("Created time-series collection: %s", COLL_FLOWS)
    else:
        summary["existing_collections"].append(COLL_FLOWS)

    flows = db[COLL_FLOWS]
    # Indexes on a time-series collection: Mongo manages the timestamp
    # index automatically. We add secondary indexes on prediction fields.
    summary["indexes_created"].extend(_ensure_indexes(flows, [
        ([("category", 1), ("timestamp", -1)], "ix_flows_category_timestamp"),
        ([("dst_ip", 1), ("timestamp", -1)], "ix_flows_dst_ip_timestamp"),
        ([("is_anomaly", 1), ("timestamp", -1)], "ix_flows_anomaly_timestamp"),
        # Throughput sparklines query by `inserted_at` (the wall-clock
        # finalisation time) so the snapshot lines up with the user's
        # perceived "now" rather than the flow's last-packet time.
        ([("inserted_at", -1)], "ix_flows_inserted_at"),
        # Geo: country code is a low-cardinality field used by the
        # world-map aggregation. Compound with timestamp so the
        # "last N seconds by country" pipeline is index-covered.
        ([("dst_country", 1), ("timestamp", -1)], "ix_flows_dst_country_timestamp"),
        # 2dsphere on the GeoJSON Point field enables $geoNear queries
        # (e.g. "alerts within 1000km of point X") and accelerates
        # spatial $group / $bucket aggregations.
        ([("location", "2dsphere")], "ix_flows_location_2dsphere"),
    ]))

    # -----------------------------------------------------------------------
    # alerts — regular collection
    # -----------------------------------------------------------------------
    if COLL_ALERTS not in existing:
        db.create_collection(COLL_ALERTS)
        summary["created_collections"].append(COLL_ALERTS)
        logger.info("Created collection: %s", COLL_ALERTS)
    else:
        summary["existing_collections"].append(COLL_ALERTS)

    alerts = db[COLL_ALERTS]
    summary["indexes_created"].extend(_ensure_indexes(alerts, [
        # TTL on timestamp_ms (stored as int, so we use a time field):
        # Use a real BSON Date in `timestamp` parallel field for the TTL index.
        ([("timestamp", 1)], "ix_alerts_timestamp_ttl",
            {"expireAfterSeconds": TTL_ALERTS_SECONDS}),
        # Dashboard query patterns:
        ([("category", 1), ("timestamp", -1)], "ix_alerts_category_timestamp"),
        ([("severity", 1), ("timestamp", -1)], "ix_alerts_severity_timestamp"),
        ([("src_ip", 1), ("timestamp", -1)], "ix_alerts_src_ip_timestamp"),
        ([("decision_signal", 1)], "ix_alerts_decision_signal"),
        # Operator feedback queries:
        ([("feedback.label", 1), ("category", 1)], "ix_alerts_feedback_label"),
    ]))

    # -----------------------------------------------------------------------
    # model_runs — regular collection
    # -----------------------------------------------------------------------
    if COLL_MODEL_RUNS not in existing:
        db.create_collection(COLL_MODEL_RUNS)
        summary["created_collections"].append(COLL_MODEL_RUNS)
        logger.info("Created collection: %s", COLL_MODEL_RUNS)
    else:
        summary["existing_collections"].append(COLL_MODEL_RUNS)

    model_runs = db[COLL_MODEL_RUNS]
    summary["indexes_created"].extend(_ensure_indexes(model_runs, [
        ([("track", 1), ("trained_at", -1)], "ix_model_runs_track_trained_at"),
        ([("model_name", 1)], "ix_model_runs_model_name"),
    ]))

    # -----------------------------------------------------------------------
    # local_baseline — singleton-ish, no special indexes needed
    # -----------------------------------------------------------------------
    if COLL_BASELINE not in existing:
        db.create_collection(COLL_BASELINE)
        summary["created_collections"].append(COLL_BASELINE)
        logger.info("Created collection: %s", COLL_BASELINE)
    else:
        summary["existing_collections"].append(COLL_BASELINE)

    # -----------------------------------------------------------------------
    # flow_feedback — small satellite collection keyed by flow _id.
    # Unique index ensures one feedback row per flow.
    # -----------------------------------------------------------------------
    if COLL_FLOW_FEEDBACK not in existing:
        db.create_collection(COLL_FLOW_FEEDBACK)
        summary["created_collections"].append(COLL_FLOW_FEEDBACK)
        logger.info("Created collection: %s", COLL_FLOW_FEEDBACK)
    else:
        summary["existing_collections"].append(COLL_FLOW_FEEDBACK)
    flow_feedback = db[COLL_FLOW_FEEDBACK]
    summary["indexes_created"].extend(_ensure_indexes(flow_feedback, [
        ([("flow_id", 1)], "ix_flow_feedback_flow_id", {"unique": True}),
        ([("at", -1)], "ix_flow_feedback_at"),
    ]))

    # -----------------------------------------------------------------------
    # ipinfo_cache — keyed by IP, surfaces IPinfo API responses across
    # restarts. TTL on `cached_at` so stale entries get re-fetched.
    # -----------------------------------------------------------------------
    if COLL_IPINFO_CACHE not in existing:
        db.create_collection(COLL_IPINFO_CACHE)
        summary["created_collections"].append(COLL_IPINFO_CACHE)
        logger.info("Created collection: %s", COLL_IPINFO_CACHE)
    else:
        summary["existing_collections"].append(COLL_IPINFO_CACHE)
    ipinfo_cache = db[COLL_IPINFO_CACHE]
    summary["indexes_created"].extend(_ensure_indexes(ipinfo_cache, [
        ([("ip", 1)], "ix_ipinfo_cache_ip", {"unique": True}),
    ]))

    return summary


def _ensure_indexes(coll, specs: list) -> list[str]:
    """
    For each (key_spec, name, [options]) tuple, create the index if missing.
    Returns the list of names actually created (existing ones skipped).
    """
    existing_names = set(coll.index_information().keys())
    created = []
    for spec in specs:
        if len(spec) == 2:
            keys, name = spec
            options = {}
        else:
            keys, name, options = spec
        if name in existing_names:
            continue
        coll.create_index(keys, name=name, **options)
        created.append(f"{coll.name}.{name}")
        logger.info("Created index: %s.%s on %s", coll.name, name, keys)
    return created


def drop_all(db=None) -> None:
    """
    Drop every NetGuard collection. Test/debug use only.
    Don't expose this through any user-facing path.
    """
    if db is None:
        db = get_db()
    for coll in (COLL_FLOWS, COLL_ALERTS, COLL_MODEL_RUNS, COLL_BASELINE,
                 COLL_FLOW_FEEDBACK, COLL_IPINFO_CACHE):
        if coll in db.list_collection_names():
            db.drop_collection(coll)
            logger.warning("Dropped collection: %s", coll)
