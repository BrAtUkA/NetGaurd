"""Health, version, and adaptive-baseline status endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import get_baseline_store, get_engine
from app.db.baseline import BASELINE_KEY, BaselineStore
from app.db.connection import ping
from app.ml.inference import InferenceEngine

router = APIRouter()


@router.get("/health")
def health():
    """Liveness check + downstream component status."""
    out: dict = {"api": "ok"}
    try:
        out["mongo"] = ping()
    except Exception as e:
        out["mongo"] = {"ok": 0, "error": str(e)}
    return out


@router.get("/version")
def version():
    return {
        "api": "0.1.0",
        "track": "C",
        "service_name": "NetGuard IDS",
    }


@router.get("/baseline")
def baseline(
    bs: BaselineStore = Depends(get_baseline_store),
    engine: InferenceEngine = Depends(get_engine),
):
    """
    Return the live adaptive baseline state plus the engine's
    currently-active anomaly threshold (so the dashboard can show
    "trained: 10.95 → live: 7.42 (n=534 samples)").
    """
    doc = bs.get(BASELINE_KEY)
    return {
        "live_baseline": doc,
        "engine_anomaly_threshold": engine.anomaly_threshold,
        "anomaly_alerts_enabled": engine.anomaly_alerts_enabled,
        "binary_threshold": engine.binary_threshold,
    }
