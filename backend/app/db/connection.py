"""
NetGuard - MongoDB connection management.

Provides both sync (pymongo) and async (motor) clients from a single
configuration source. The inference / processing path uses sync; the
FastAPI WebSocket layer (when built) will use async via motor.

Settings are read from environment variables (or `setup/.env` if
python-dotenv is in use):

    MONGO_URI       (default: mongodb://localhost:27017)
    MONGO_DB        (default: netguard)
    MONGO_TIMEOUT   (default: 3000 ms — tight to fail fast on misconfig)
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

# We import pymongo lazily so that import-time failures (e.g. on machines
# without Mongo running) don't break the rest of the app's imports.
_sync_client: Optional["MongoClient"] = None  # noqa: F821 (forward ref)
_async_client = None  # motor.motor_asyncio.AsyncIOMotorClient when initialized


@dataclass
class MongoSettings:
    uri: str = "mongodb://localhost:27017"
    db_name: str = "netguard"
    timeout_ms: int = 3000

    @classmethod
    def from_env(cls) -> "MongoSettings":
        return cls(
            uri=os.environ.get("MONGO_URI", "mongodb://localhost:27017"),
            db_name=os.environ.get("MONGO_DB", "netguard"),
            timeout_ms=int(os.environ.get("MONGO_TIMEOUT", "3000")),
        )


def get_sync_client(settings: MongoSettings | None = None):
    """
    Lazy-initialised global sync client. Reuse across the inference path
    so we're not opening connections per flow.
    """
    global _sync_client
    if _sync_client is not None:
        return _sync_client

    from pymongo import MongoClient

    s = settings or MongoSettings.from_env()
    _sync_client = MongoClient(
        s.uri,
        serverSelectionTimeoutMS=s.timeout_ms,
        connectTimeoutMS=s.timeout_ms,
        # Reasonable write concern for an analytics IDS — durability
        # over latency. Override in tests for speed.
        w="majority",
    )
    return _sync_client


def get_async_client(settings: MongoSettings | None = None):
    """Lazy-initialised global async (motor) client for FastAPI use."""
    global _async_client
    if _async_client is not None:
        return _async_client

    from motor.motor_asyncio import AsyncIOMotorClient

    s = settings or MongoSettings.from_env()
    _async_client = AsyncIOMotorClient(
        s.uri,
        serverSelectionTimeoutMS=s.timeout_ms,
        connectTimeoutMS=s.timeout_ms,
    )
    return _async_client


def get_db(settings: MongoSettings | None = None):
    """Convenience: sync pymongo Database object for the netguard DB."""
    s = settings or MongoSettings.from_env()
    client = get_sync_client(s)
    return client[s.db_name]


def get_async_db(settings: MongoSettings | None = None):
    """Convenience: async motor Database object for the netguard DB."""
    s = settings or MongoSettings.from_env()
    client = get_async_client(s)
    return client[s.db_name]


def ping(settings: MongoSettings | None = None) -> dict:
    """
    Health check. Returns {ok: 1, version: ...} on success, raises on failure.
    Useful for the smoke test and for FastAPI's `/health` endpoint later.
    """
    s = settings or MongoSettings.from_env()
    client = get_sync_client(s)
    info = client.server_info()
    db_names = client.list_database_names()
    return {
        "ok": 1,
        "version": info.get("version"),
        "uri": s.uri,
        "db_name": s.db_name,
        "db_exists": s.db_name in db_names,
    }
