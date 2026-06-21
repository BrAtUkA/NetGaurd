"""Capture-control endpoints: start, stop, status, list-interfaces."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.capture_worker import CaptureWorker
from app.api.deps import get_capture_worker

router = APIRouter()


class CaptureStartRequest(BaseModel):
    interface: str = Field(..., description="Friendly name (e.g. 'Ethernet') or NPF device path")
    duration_seconds: int | None = Field(None, ge=10, le=86400,
                                         description="Optional cap; capture stops after this many seconds")
    track: str = Field("auto", description="Which inference model to load: 'auto', 'c', 'd', etc.")


@router.get("/interfaces")
def list_interfaces():
    """Available network interfaces with their NPF paths."""
    from app.capture._npcap_setup import list_windows_interfaces
    return {"interfaces": list_windows_interfaces()}


@router.post("/start")
def start_capture(
    req: CaptureStartRequest,
    worker: CaptureWorker = Depends(get_capture_worker),
):
    try:
        status = worker.start(
            req.interface,
            duration_seconds=req.duration_seconds,
            track=req.track,
        )
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    return status.as_dict()


@router.post("/stop")
def stop_capture(worker: CaptureWorker = Depends(get_capture_worker)):
    return worker.stop().as_dict()


@router.get("/status")
def capture_status(worker: CaptureWorker = Depends(get_capture_worker)):
    return worker.status().as_dict()
