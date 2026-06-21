"""
NetGuard - alerts collection insert/query API + change-stream subscriber.

The `alerts` collection stores one document per Alert returned by the
inference engine (None alerts are NOT stored here — they go only to
`flows` as benign records).

Carries the full Alert dataclass payload including multiclass_probs and
flow_stats, plus an operator-mutable `feedback` sub-document the dashboard
writes when an analyst tags an alert as TP/FP.

Watched by a change stream — the FastAPI WebSocket layer subscribes to
new inserts and pushes them to connected dashboard clients.
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Iterable, Iterator

from app.db.connection import get_db
from app.db.schema import COLL_ALERTS

logger = logging.getLogger(__name__)


def alert_to_doc(alert) -> dict:
    """
    Convert an Alert dataclass into a Mongo document.
    Adds a BSON `timestamp` field (Date) for TTL + range queries; keeps
    the original `timestamp_ms` int for precise comparisons.

    Also enriches with the same geo fields the flow docs carry —
    `remote_ip`, `dst_country`, `dst_country_name`, `dst_city`,
    `location` (GeoJSON Point), `dst_asn`, `dst_as_name`. This lets
    the world-map's "alerts only" view aggregate directly on the
    alerts collection instead of trying to update flow docs (which
    isn't possible on a time-series collection without the metaField
    filter).
    """
    if hasattr(alert, "to_mongo_dict"):
        d = alert.to_mongo_dict()
    elif hasattr(alert, "__dataclass_fields__"):
        d = asdict(alert)
    else:
        d = dict(alert)

    # TTL + range index uses BSON Date; derive from timestamp_ms.
    ts_ms = int(d.get("timestamp_ms", int(datetime.now(timezone.utc).timestamp() * 1000)))
    d["timestamp"] = datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc)

    # Geo enrichment — same shape as flow docs so the world-map
    # aggregations can swap source collection transparently. Uses the
    # shared geoip singleton, so MaxMind + IPinfo Lite mmdbs are both
    # consulted. The IPinfo standard API (paid feature) is NOT called
    # here to keep insert latency bounded.
    if "remote_ip" not in d:
        _enrich_alert_geo(d)

    # Initialise the operator feedback container if missing.
    d.setdefault("feedback", None)
    d.setdefault("tags", [])
    d.setdefault("notes", "")

    return d


def _enrich_alert_geo(d: dict) -> None:
    """Mutate `d` to add the same geo fields a flow doc carries.
    Local import keeps the geo module out of the alert_store import
    chain (alert_store is imported from very low-level places)."""
    try:
        from app.geo.geoip_lookup import get_geoip
        g = get_geoip()
        src_ip = d.get("src_ip")
        dst_ip = d.get("dst_ip")
        src_geo = g.lookup(src_ip) if src_ip else None
        dst_geo = g.lookup(dst_ip) if dst_ip else None
        # Pick the public endpoint — mirrors flow_processor._geo_for.
        if dst_geo is not None and not dst_geo.is_internal:
            chosen, remote_ip = dst_geo, dst_ip
        elif src_geo is not None and not src_geo.is_internal:
            chosen, remote_ip = src_geo, src_ip
        elif dst_geo is not None:
            chosen, remote_ip = dst_geo, dst_ip
        elif src_geo is not None:
            chosen, remote_ip = src_geo, src_ip
        else:
            return
        d["remote_ip"]        = remote_ip
        d["dst_country"]      = chosen.country_code
        d["dst_country_name"] = chosen.country_name
        d["dst_city"]         = chosen.city
        d["is_internal_flow"] = bool(chosen.is_internal)
        d["dst_asn"]          = chosen.asn
        d["dst_as_name"]      = chosen.as_name
        d["dst_as_domain"]    = chosen.as_domain
        if chosen.latitude is not None and chosen.longitude is not None:
            d["location"] = {
                "type": "Point",
                "coordinates": [float(chosen.longitude), float(chosen.latitude)],
            }
    except Exception as e:
        logger.debug("alert geo enrichment failed: %s", e)


class AlertStore:
    """Sync insert/query API over the `alerts` collection."""

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()
        self.coll = self.db[COLL_ALERTS]

    # -------- writes --------

    def insert_one(self, alert) -> Any:
        return self.coll.insert_one(alert_to_doc(alert)).inserted_id

    def insert_many(self, alerts: Iterable) -> int:
        docs = [alert_to_doc(a) for a in alerts]
        if not docs:
            return 0
        return len(self.coll.insert_many(docs, ordered=False).inserted_ids)

    # -------- reads --------

    def recent(self, limit: int = 100) -> list[dict]:
        return list(self.coll.find().sort("timestamp", -1).limit(limit))

    def by_category(self, category: str, limit: int = 100) -> list[dict]:
        return list(
            self.coll.find({"category": category})
            .sort("timestamp", -1)
            .limit(limit)
        )

    def by_src_ip(
        self, src_ip: str, since_ms: int | None = None, limit: int = 100,
    ) -> list[dict]:
        q: dict = {"src_ip": src_ip}
        if since_ms is not None:
            q["timestamp"] = {"$gte": datetime.fromtimestamp(since_ms / 1000, tz=timezone.utc)}
        return list(self.coll.find(q).sort("timestamp", -1).limit(limit))

    def by_severity(self, severity: str, limit: int = 100) -> list[dict]:
        return list(
            self.coll.find({"severity": severity})
            .sort("timestamp", -1).limit(limit)
        )

    def count_recent(self, n_seconds: int = 60) -> int:
        cutoff_dt = datetime.fromtimestamp(
            datetime.now(timezone.utc).timestamp() - n_seconds, tz=timezone.utc,
        )
        return self.coll.count_documents({"timestamp": {"$gte": cutoff_dt}})

    # -------- operator feedback --------

    def set_feedback(
        self, alert_id, label: str, by: str = "operator", reason: str | None = None,
    ) -> bool:
        """
        Tag an alert with operator feedback. label in {"true_positive",
        "false_positive", "needs_review"}. Returns True if the alert was
        found and updated.
        """
        if label not in {"true_positive", "false_positive", "needs_review"}:
            raise ValueError(f"unknown feedback label: {label!r}")
        result = self.coll.update_one(
            {"_id": alert_id},
            {"$set": {
                "feedback": {
                    "label": label,
                    "reason": reason,
                    "by": by,
                    "at": datetime.now(timezone.utc),
                }
            }},
        )
        return result.modified_count > 0

    def add_tag(self, alert_id, tag: str) -> bool:
        result = self.coll.update_one(
            {"_id": alert_id},
            {"$addToSet": {"tags": tag}},
        )
        return result.modified_count > 0

    # -------- change streams (real-time push) --------

    def watch_inserts(self) -> Iterator[dict]:
        """
        Sync change-stream iterator yielding {operation, alert_doc} for each
        new insert. Used by simple loops; for FastAPI use watch_inserts_async.

        Note: change streams require MongoDB to be running as a replica set
        or a sharded cluster. Standalone mongod doesn't support them. If
        the local Mongo is a standalone (default), `with_pipeline` will
        raise — caller can catch and fall back to polling.
        """
        pipeline = [{"$match": {"operationType": "insert"}}]
        with self.coll.watch(pipeline=pipeline) as stream:
            for change in stream:
                yield {
                    "operation": change.get("operationType"),
                    "alert": change.get("fullDocument"),
                    "_id": change.get("documentKey", {}).get("_id"),
                }

    async def watch_inserts_async(self) -> AsyncIterator[dict]:
        """
        Async variant for FastAPI. Requires motor.
        Same caveat about replica-set requirement.
        """
        from app.db.connection import get_async_db
        from app.db.schema import COLL_ALERTS as _AL
        adb = get_async_db()
        async_coll = adb[_AL]
        pipeline = [{"$match": {"operationType": "insert"}}]
        async with async_coll.watch(pipeline=pipeline) as stream:
            async for change in stream:
                yield {
                    "operation": change.get("operationType"),
                    "alert": change.get("fullDocument"),
                    "_id": change.get("documentKey", {}).get("_id"),
                }
