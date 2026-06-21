"""
Aggregation endpoints — one per `DashboardAggregations` pipeline.

The dashboard's analytics panels each call one of these. Heavy lifting
happens in MongoDB's pipeline language; this layer just wraps the result.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_aggregations, get_flow_store
from app.api.routes.alerts import _serialise
from app.db.aggregations import DashboardAggregations
from app.db.flow_store import FlowStore

router = APIRouter()


def _pack(rows: list) -> dict:
    return {"count": len(rows), "rows": [_serialise(r) for r in rows]}


@router.get("/top-source-ips")
def top_source_ips(
    n_seconds: int = Query(300, ge=10, le=86400),
    limit: int = Query(10, ge=1, le=100),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    return _pack(agg.top_source_ips(n_seconds=n_seconds, limit=limit))


@router.get("/category-distribution")
def category_distribution(
    n_seconds: int = Query(3600, ge=60, le=86400),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    return _pack(agg.category_distribution(n_seconds=n_seconds))


@router.get("/alert-rate")
def alert_rate(
    n_seconds: int = Query(3600, ge=60, le=86400),
    bucket_seconds: int = Query(60, ge=10, le=3600),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    return _pack(agg.alert_rate_buckets(n_seconds=n_seconds, bucket_seconds=bucket_seconds))


@router.get("/ip-forensic-timeline/{src_ip}")
def ip_forensic_timeline(
    src_ip: str,
    n_seconds: int = Query(3600, ge=60, le=86400),
    limit: int = Query(200, ge=1, le=1000),
    agg: DashboardAggregations = Depends(get_aggregations),
    flow_store: FlowStore = Depends(get_flow_store),
):
    """Per-IP forensic timeline + spliced operator feedback so the
    confirmed / false dots can render in the timeline rows."""
    rows = agg.ip_forensic_timeline(src_ip=src_ip, n_seconds=n_seconds, limit=limit)
    fb = flow_store.get_feedback_map([r["_id"] for r in rows if "_id" in r])
    for r in rows:
        f = fb.get(r.get("_id"))
        if f is not None:
            r["feedback"] = {
                "label":  f.get("label"),
                "reason": f.get("reason"),
                "by":     f.get("by"),
                "at":     f.get("at"),
            }
    return _pack(rows)


@router.get("/throughput")
def throughput(
    n_seconds: int = Query(15, ge=1, le=120),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """Live pps / Mbps / flows-per-second over the last N seconds."""
    return agg.throughput(n_seconds=n_seconds)


@router.get("/throughput-series")
def throughput_series(
    n_seconds: int = Query(60, ge=10, le=600),
    bucket_seconds: int = Query(1, ge=1, le=60),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """Per-second pps/Mbps/fps series for the KPI sparklines."""
    return _pack(agg.throughput_series(n_seconds=n_seconds, bucket_seconds=bucket_seconds))


@router.get("/anomaly-heatmap")
def anomaly_heatmap(
    n_seconds: int = Query(3600, ge=60, le=86400),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    return _pack(agg.anomaly_heatmap(n_seconds=n_seconds))


@router.get("/port-pressure")
def port_pressure(
    n_seconds: int = Query(1800, ge=60, le=86400),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    return agg.port_pressure(n_seconds=n_seconds)


@router.get("/feedback-summary")
def feedback_summary(agg: DashboardAggregations = Depends(get_aggregations)):
    return _pack(agg.feedback_summary())


@router.get("/confidence-trend")
def confidence_trend(
    n_seconds: int = Query(3600, ge=60, le=86400),
    bucket_seconds: int = Query(300, ge=60, le=3600),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    return _pack(agg.confidence_trend(n_seconds=n_seconds, bucket_seconds=bucket_seconds))


@router.get("/geo-distribution")
def geo_distribution(
    n_seconds: int = Query(900, ge=60, le=86400),
    alerts_only: bool = Query(False),
    direction: str = Query("all", regex="^(all|inbound|outbound)$"),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """Per-country aggregate (flows + alerts) for the world-map view."""
    return _pack(agg.geo_distribution(
        n_seconds=n_seconds, alerts_only=alerts_only, direction=direction,
    ))


@router.get("/geo-arcs")
def geo_arcs(
    n_seconds: int = Query(300, ge=30, le=86400),
    limit: int = Query(250, ge=1, le=1000),
    alerts_only: bool = Query(False),
    direction: str = Query("all", regex="^(all|inbound|outbound)$"),
    q: str = Query("", max_length=120),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """Top-N most-active remote endpoints to draw arcs to on the map.

    Returns fast — MaxMind coordinates only. The dashboard then calls
    /api/geo/precision-batch in a follow-up pass to overlay IPinfo's
    precise coords.

    `direction` filters by direction relative to the operator:
    inbound (remote → home), outbound (home → remote), or all.
    """
    return _pack(agg.geo_arcs(
        n_seconds=n_seconds, limit=limit, alerts_only=alerts_only,
        direction=direction, q=q,
    ))


@router.get("/geo-arcs/by-country/{country}")
def geo_arcs_by_country(
    country: str,
    n_seconds: int = Query(300, ge=30, le=86400),
    limit: int = Query(250, ge=1, le=1000),
    alerts_only: bool = Query(False),
    direction: str = Query("all", regex="^(all|inbound|outbound)$"),
    q: str = Query("", max_length=120),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """All remote endpoints inside a single country, ranked by flow
    count. Used by the world map when the user clicks a country —
    the smart top-N pool only carries 250 globally, so a country with
    20 endpoints may have only 1 of them in the pool. This endpoint
    lifts that constraint when the user explicitly drills in."""
    return _pack(agg.geo_arcs_by_country(
        country=country.upper(),
        n_seconds=n_seconds, limit=limit,
        alerts_only=alerts_only, direction=direction, q=q,
    ))


@router.get("/max-bytes-per-ip")
def max_bytes_per_ip(
    n_seconds: int = Query(900, ge=60, le=86400),
    alerts_only: bool = Query(False),
    direction: str = Query("all", regex="^(all|inbound|outbound)$"),
    q: str = Query("", max_length=120),
    country: str = Query("", max_length=8),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """Highest per-IP byte total in the window — drives the upper end
    of the world-map byte scrubber so the slider scale reflects the
    *whole* dataset, not just the loaded top-N pool."""
    return {"max_bytes": agg.max_bytes_per_ip(
        n_seconds=n_seconds, alerts_only=alerts_only,
        direction=direction, q=q,
        country=(country.upper() or None),
    )}


@router.get("/internal-traffic")
def internal_traffic(
    n_seconds: int = Query(900, ge=60, le=86400),
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """Counter of LAN-only flows/alerts the map can't plot geographically."""
    return agg.internal_traffic_summary(n_seconds=n_seconds)
