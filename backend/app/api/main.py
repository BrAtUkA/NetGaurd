"""
NetGuard - FastAPI application root.

Wires up the lifespan (startup / shutdown), CORS, and includes every
route module. Run with:

    uvicorn app.api.main:app --reload
    # or with explicit host/port:
    uvicorn app.api.main:app --host 0.0.0.0 --port 8000

The dashboard (Vite dev server on :5173) hits this API; production
would have the dashboard served by the same uvicorn (or behind nginx).
"""

from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

# UTF-8 stdout (Windows)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Ensure backend/ is on sys.path (lets `uvicorn app.api.main:app` work
# regardless of which directory uvicorn was launched from).
_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.capture_worker import CaptureWorker
from app.api.replay_worker import ReplayWorker
from app.api.routes import aggregations as agg_routes
from app.api.routes import alerts as alert_routes
from app.api.routes import capture as capture_routes
from app.api.routes import flows as flow_routes
from app.api.routes import geo as geo_routes
from app.api.routes import health as health_routes
from app.api.routes import models as model_routes
from app.api.routes import replay as replay_routes
from app.api.websocket import ws_router
from app.db.aggregations import DashboardAggregations
from app.db.alert_store import AlertStore
from app.db.baseline import BaselineStore
from app.db.connection import get_db
from app.db.flow_store import FlowStore
from app.db.model_registry import ModelRegistry
from app.db.schema import bootstrap
from app.ml.inference import InferenceEngine
from app.processing.behavioral_detector import BehavioralDetector
from app.processing.flow_processor import FlowProcessor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("netguard.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown for the FastAPI app."""
    logger.info("=" * 64)
    logger.info("NetGuard API starting up")
    logger.info("=" * 64)

    # 1. Mongo bootstrap (idempotent)
    db = get_db()
    summary = bootstrap(db)
    logger.info("Mongo bootstrap: created=%d, existing=%d, indexes_created=%d",
                len(summary["created_collections"]),
                len(summary["existing_collections"]),
                len(summary["indexes_created"]))

    # 2. Stores
    app.state.flow_store = FlowStore(db)
    app.state.alert_store = AlertStore(db)
    app.state.baseline_store = BaselineStore(db)
    app.state.aggregations = DashboardAggregations(db)
    app.state.model_registry = ModelRegistry(db)

    # 3. Refresh model_runs registry from any existing models_*/ JSONs
    res = app.state.model_registry.ingest_default_tracks()
    logger.info("Model registry: %s", res)

    # 4. Inference engine + processor
    app.state.engine = InferenceEngine.from_default_models()
    app.state.processor = FlowProcessor(
        engine=app.state.engine,
        flow_store=app.state.flow_store,
        alert_store=app.state.alert_store,
        baseline_store=app.state.baseline_store,
    )

    # 5. Capture worker (idle until /capture/start hits it)
    app.state.capture_worker = CaptureWorker(processor=app.state.processor)

    # 5b. Replay worker (demo mode — paced CSV through the engine)
    app.state.replay_worker = ReplayWorker(
        flow_store=app.state.flow_store,
        alert_store=app.state.alert_store,
    )

    # 6. Behavioral detector (Layer 3) — periodic aggregation that catches
    #    pattern-level attacks (port scans, distributed bursts) that the
    #    per-flow ML model misses on real-world traffic. Runs every 6s
    #    against a 60s sliding window of recent flows.
    app.state.behavioral_detector = BehavioralDetector(
        alert_store=app.state.alert_store,
        flow_store=app.state.flow_store,
        window_seconds=60,
        tick_seconds=6,
    )
    await app.state.behavioral_detector.start()

    logger.info("Startup complete; capture is IDLE; POST /api/capture/start to begin")
    yield

    # ---- shutdown ----
    logger.info("Shutting down — stopping behavioral detector + capture worker")
    try:
        await app.state.behavioral_detector.stop()
    except Exception as e:
        logger.warning("Error stopping behavioral detector: %s", e)
    try:
        app.state.capture_worker.stop(timeout=20)
    except Exception as e:
        logger.warning("Error stopping capture: %s", e)
    logger.info("Goodbye")


app = FastAPI(
    title="NetGuard IDS API",
    description="Real-time network IDS — capture, inference, persistence, and dashboard analytics.",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS — Vite dev server runs at localhost:5173
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount all routes under /api
app.include_router(health_routes.router, prefix="/api", tags=["health"])
app.include_router(alert_routes.router, prefix="/api/alerts", tags=["alerts"])
app.include_router(flow_routes.router, prefix="/api/flows", tags=["flows"])
app.include_router(agg_routes.router, prefix="/api/agg", tags=["aggregations"])
app.include_router(model_routes.router, prefix="/api/models", tags=["models"])
app.include_router(capture_routes.router, prefix="/api/capture", tags=["capture"])
app.include_router(replay_routes.router, prefix="/api/replay", tags=["replay"])
app.include_router(geo_routes.router, prefix="/api/geo", tags=["geo"])
app.include_router(ws_router, prefix="/ws", tags=["websocket"])
