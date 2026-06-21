"""Alerts query + operator-feedback endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.deps import get_alert_store
from app.db.alert_store import AlertStore

router = APIRouter()


def _serialise(doc: dict) -> dict:
    """Convert a Mongo doc to a JSON-safe dict (ObjectId, datetime → str).

    Datetime handling — important for client-side correctness:

    BSON stores all timestamps in UTC, but pymongo returns them as
    *timezone-naive* Python datetime objects. Calling `.isoformat()`
    on a naive datetime emits a string without a timezone suffix
    (`"2026-05-14T10:21:24.990000"`). The browser's `new Date()`
    interprets such strings as LOCAL time per the ECMA spec, which
    silently shifts every timestamp by the operator's UTC offset.
    In a UTC+5 region that surfaces as "5h ago" labels for flows
    that actually arrived seconds ago.

    Fix: stamp UTC explicitly on any naive datetime, then emit a
    `Z`-suffixed ISO string so the browser parses it as UTC. Aware
    datetimes pass through unchanged (just trimmed to `Z` form).
    """
    if doc is None:
        return None
    out: dict = {}
    for k, v in doc.items():
        if isinstance(v, ObjectId):
            out[k] = str(v)
        elif isinstance(v, datetime):
            if v.tzinfo is None:
                v = v.replace(tzinfo=timezone.utc)
            s = v.isoformat()
            # Prefer the compact `Z` suffix over `+00:00`. Both are
            # ISO 8601, but `Z` is the one most monitoring tools use.
            if s.endswith("+00:00"):
                s = s[:-6] + "Z"
            out[k] = s
        elif hasattr(v, "isoformat"):
            # `date` (no time) and other date-like things — leave alone.
            out[k] = v.isoformat()
        elif isinstance(v, dict):
            out[k] = _serialise(v)
        elif isinstance(v, list):
            out[k] = [_serialise(x) if isinstance(x, dict) else x for x in v]
        else:
            out[k] = v
    return out


class FeedbackRequest(BaseModel):
    label: str = Field(..., description='one of "true_positive", "false_positive", "needs_review"')
    reason: str | None = None
    by: str = "operator"


@router.get("/recent")
def recent_alerts(
    limit: int = Query(100, ge=1, le=500),
    store: AlertStore = Depends(get_alert_store),
):
    """Most-recent alerts. The dashboard's main alert feed."""
    docs = store.recent(limit=limit)
    return {"count": len(docs), "alerts": [_serialise(d) for d in docs]}


@router.get("/by-category/{category}")
def alerts_by_category(
    category: str, limit: int = Query(100, ge=1, le=500),
    store: AlertStore = Depends(get_alert_store),
):
    docs = store.by_category(category, limit=limit)
    return {"count": len(docs), "alerts": [_serialise(d) for d in docs]}


@router.get("/by-severity/{severity}")
def alerts_by_severity(
    severity: str, limit: int = Query(100, ge=1, le=500),
    store: AlertStore = Depends(get_alert_store),
):
    docs = store.by_severity(severity, limit=limit)
    return {"count": len(docs), "alerts": [_serialise(d) for d in docs]}


@router.get("/by-src-ip/{src_ip}")
def alerts_by_src_ip(
    src_ip: str, limit: int = Query(100, ge=1, le=500),
    store: AlertStore = Depends(get_alert_store),
):
    docs = store.by_src_ip(src_ip, limit=limit)
    return {"count": len(docs), "alerts": [_serialise(d) for d in docs]}


@router.get("/{alert_id}")
def get_alert(alert_id: str, store: AlertStore = Depends(get_alert_store)):
    try:
        oid = ObjectId(alert_id)
    except InvalidId:
        raise HTTPException(400, f"invalid alert_id: {alert_id!r}")
    doc = store.coll.find_one({"_id": oid})
    if doc is None:
        raise HTTPException(404, "alert not found")
    return _serialise(doc)


@router.patch("/{alert_id}/feedback")
def set_feedback(
    alert_id: str, payload: FeedbackRequest,
    store: AlertStore = Depends(get_alert_store),
):
    """Operator tags an alert as true positive / false positive / needs review."""
    try:
        oid = ObjectId(alert_id)
    except InvalidId:
        raise HTTPException(400, f"invalid alert_id: {alert_id!r}")
    try:
        ok = store.set_feedback(oid, label=payload.label, by=payload.by, reason=payload.reason)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not ok:
        raise HTTPException(404, "alert not found or unchanged")
    return {"ok": True, "alert_id": alert_id, "label": payload.label}
