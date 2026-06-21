"""Replay-mode endpoints (demo mode). Feeds CIC-IDS data through the live
engine so the dashboard shows alerts firing in a controlled, repeatable way."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.replay_worker import ReplayWorker, list_datasets

router = APIRouter()


class ReplayStartRequest(BaseModel):
    dataset_id: str = Field(..., description="Dataset id from /api/replay/datasets")
    track: str = Field("auto", description="'auto', 'c', 'd', etc.")
    speed_per_sec: float = Field(8.0, ge=0.5, le=200, description="Flows per second pace")


def _get_worker(request: Request) -> ReplayWorker:
    worker = getattr(request.app.state, "replay_worker", None)
    if worker is None:
        raise HTTPException(503, "replay worker not initialised")
    return worker


@router.get("/datasets")
def get_datasets():
    """Curated demo datasets."""
    return {"datasets": list_datasets()}


@router.get("/tracks")
def get_tracks():
    """Which tracks have models on disk + which is currently auto-resolved."""
    from pathlib import Path
    import json
    ml_root = Path(__file__).resolve().parent.parent.parent / "ml"
    available = []
    for track_id in ("a", "b", "c", "d", "e"):
        d = ml_root / f"models_{track_id}"
        if d.exists() and (d / "feature_names.json").exists():
            meta_path = d / "training_metadata.json"
            meta = {}
            try:
                if meta_path.exists():
                    meta = json.loads(meta_path.read_text())
            except Exception:
                pass
            available.append({
                "id": track_id,
                "name": f"Track {track_id.upper()}",
                "validation_passed": meta.get("validation", {}).get("validation_passed", None),
                "trained_at": meta.get("trained_at"),
                "n_features": meta.get("n_features"),
            })
    # Auto-resolution result
    from app.ml.inference import resolve_models_dir
    try:
        auto_dir = resolve_models_dir()
        auto = auto_dir.name.replace("models_", "")
    except Exception:
        auto = None
    return {"tracks": available, "auto": auto}


@router.post("/start")
async def replay_start(req: ReplayStartRequest, request: Request):
    worker = _get_worker(request)
    try:
        status = await worker.start(req.dataset_id, track=req.track,
                                    speed_per_sec=req.speed_per_sec)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    return status.as_dict()


@router.post("/stop")
async def replay_stop(request: Request):
    worker = _get_worker(request)
    status = await worker.stop()
    return status.as_dict()


@router.get("/status")
def replay_status(request: Request):
    worker = _get_worker(request)
    return worker.status().as_dict()
