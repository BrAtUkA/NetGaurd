"""
NetGuard - FastAPI dependency injection helpers.

Holds references to the singletons that the route handlers need:
    InferenceEngine, FlowProcessor, FlowStore, AlertStore,
    DashboardAggregations, BaselineStore, ModelRegistry,
    CaptureWorker.

The lifespan context (`api.main.lifespan`) constructs these at startup
and stashes them on `app.state`. Routes use `Depends(get_processor)`
etc. to access them. This keeps the routes free of import-time side
effects and makes them testable with TestClient + a mock app.state.
"""

from __future__ import annotations

from fastapi import Request

from app.db.aggregations import DashboardAggregations
from app.db.alert_store import AlertStore
from app.db.baseline import BaselineStore
from app.db.flow_store import FlowStore
from app.db.model_registry import ModelRegistry
from app.ml.inference import InferenceEngine
from app.processing.flow_processor import FlowProcessor


def get_engine(request: Request) -> InferenceEngine:
    return request.app.state.engine


def get_processor(request: Request) -> FlowProcessor:
    return request.app.state.processor


def get_flow_store(request: Request) -> FlowStore:
    return request.app.state.flow_store


def get_alert_store(request: Request) -> AlertStore:
    return request.app.state.alert_store


def get_aggregations(request: Request) -> DashboardAggregations:
    return request.app.state.aggregations


def get_baseline_store(request: Request) -> BaselineStore:
    return request.app.state.baseline_store


def get_model_registry(request: Request) -> ModelRegistry:
    return request.app.state.model_registry


def get_capture_worker(request: Request):
    """The CaptureWorker singleton (typed loosely to avoid circular import)."""
    return request.app.state.capture_worker
