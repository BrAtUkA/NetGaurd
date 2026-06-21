"""Flows query endpoints — forensic timelines + recent + feedback."""

from __future__ import annotations

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.deps import get_flow_store
from app.api.routes.alerts import _serialise
from app.db.flow_store import FlowStore

router = APIRouter()


class FlowFeedbackRequest(BaseModel):
    label: str = Field(..., description="'confirmed' (true benign) or 'false' (missed attack)")
    by: str = Field("operator", description="Who is submitting the feedback")
    reason: str | None = Field(None, description="Optional free-text rationale")


@router.get("/recent")
def recent_flows(
    n_seconds: int = Query(60, ge=1, le=3600),
    limit: int = Query(500, ge=1, le=2000),
    store: FlowStore = Depends(get_flow_store),
):
    """Most-recent flows for the live traffic chart, with any operator
    feedback spliced in so the dashboard can render the Confirmed /
    False badges without an N+1 round trip."""
    docs = store.recent(n_seconds=n_seconds, limit=limit)
    fb = store.get_feedback_map([d["_id"] for d in docs if "_id" in d])
    for d in docs:
        row = fb.get(d.get("_id"))
        if row is not None:
            d["feedback"] = {
                "label": row.get("label"),
                "reason": row.get("reason"),
                "by": row.get("by"),
                "at": row.get("at"),
            }
    return {"count": len(docs), "flows": [_serialise(d) for d in docs]}


@router.get("/by-src-ip/{src_ip}")
def flows_by_src_ip(
    src_ip: str,
    since_ms: int | None = None,
    until_ms: int | None = None,
    limit: int = Query(500, ge=1, le=2000),
    store: FlowStore = Depends(get_flow_store),
):
    """
    Forensic timeline for a source IP. The dashboard's "drill into this
    IP" view consumes this. For the joined view (flows + the alerts they
    triggered), see /api/agg/ip-forensic-timeline.
    """
    docs = store.for_src_ip(src_ip, since_ms=since_ms, until_ms=until_ms, limit=limit)
    return {"count": len(docs), "flows": [_serialise(d) for d in docs]}


@router.get("/count")
def flows_count(
    n_seconds: int = Query(60, ge=1, le=3600),
    store: FlowStore = Depends(get_flow_store),
):
    """How many flows in the last N seconds. Drives the traffic-rate display."""
    return {"n_seconds": n_seconds, "count": store.count_recent(n_seconds=n_seconds)}


@router.get("/{flow_id}")
def get_flow(
    flow_id: str,
    store: FlowStore = Depends(get_flow_store),
):
    """Fetch a single flow document by id — used by the flow-detail card."""
    try:
        oid = ObjectId(flow_id)
    except InvalidId:
        raise HTTPException(400, f"invalid flow_id: {flow_id!r}")
    doc = store.find_by_id(oid)
    if doc is None:
        raise HTTPException(404, "flow not found")
    return _serialise(doc)


@router.patch("/{flow_id}/feedback")
def set_flow_feedback(
    flow_id: str, payload: FlowFeedbackRequest,
    store: FlowStore = Depends(get_flow_store),
):
    """Operator tags a benign flow as confirmed-benign or a missed attack."""
    try:
        oid = ObjectId(flow_id)
    except InvalidId:
        raise HTTPException(400, f"invalid flow_id: {flow_id!r}")
    try:
        ok = store.set_feedback(oid, label=payload.label, by=payload.by, reason=payload.reason)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not ok:
        raise HTTPException(404, "flow not found or unchanged")
    return {"ok": True, "flow_id": flow_id, "label": payload.label}
