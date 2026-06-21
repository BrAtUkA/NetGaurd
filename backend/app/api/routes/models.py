"""Model-registry endpoints: Track A/B/C metadata + comparison."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_model_registry
from app.api.routes.alerts import _serialise
from app.db.model_registry import ModelRegistry

router = APIRouter()


@router.get("/all")
def all_tracks(reg: ModelRegistry = Depends(get_model_registry)):
    return {"tracks": [_serialise(d) for d in reg.all_tracks()]}


@router.get("/comparison")
def comparison(reg: ModelRegistry = Depends(get_model_registry)):
    """Side-by-side metric table for the report's 'comparative performance' panel."""
    return {"rows": [_serialise(r) for r in reg.comparison_table()]}


@router.get("/{track}")
def get_track(track: str, reg: ModelRegistry = Depends(get_model_registry)):
    doc = reg.get_track(track)
    if doc is None:
        raise HTTPException(404, f"track {track!r} not in registry")
    return _serialise(doc)


@router.post("/refresh")
def refresh_registry(reg: ModelRegistry = Depends(get_model_registry)):
    """Re-ingest the on-disk model_*/ JSON files. Useful after retraining."""
    res = reg.ingest_default_tracks()
    return {"ingested": res}
