"""
NetGuard - WebSocket endpoint for real-time alert push.

Subscribes to MongoDB's change stream on the `alerts` collection and
broadcasts each new insert to connected clients as JSON. Mongo runs as
a single-node replica set (rs0) which enables change streams.

Why change streams over polling:
  * Lower latency (~ms vs the ~200ms of a polling loop)
  * Mongo handles fan-out — server doesn't have to maintain a
    per-client cursor in Python
  * Persistence and broadcast are the same operation (we don't have to
    coordinate "did we both see this?" between two paths)

Caveats and behaviour:
  * Standalone Mongo (no replica set) doesn't support change streams.
    The server logs a clear error and clients receive a "watch_failed"
    message. The current install is configured as a single-node RS, so
    this works.
  * Clients can subscribe with optional ?categories=DDoS,DoS query
    params to filter server-side (saves bandwidth on busy networks).
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Set

from bson import ObjectId
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.db.connection import get_async_db
from app.db.schema import COLL_ALERTS

logger = logging.getLogger("netguard.ws")

ws_router = APIRouter()


def _jsonify(doc: dict) -> dict:
    """Make a Mongo doc JSON-serialisable for the WS message."""
    out: dict = {}
    for k, v in doc.items():
        if isinstance(v, ObjectId):
            out[k] = str(v)
        elif hasattr(v, "isoformat"):
            out[k] = v.isoformat()
        elif isinstance(v, dict):
            out[k] = _jsonify(v)
        elif isinstance(v, list):
            out[k] = [_jsonify(x) if isinstance(x, dict) else x for x in v]
        else:
            out[k] = v
    return out


@ws_router.websocket("/alerts")
async def alerts_websocket(
    ws: WebSocket,
    categories: str = Query("", description="Comma-separated categories to include; empty = all"),
    severities: str = Query("", description="Comma-separated severities to include; empty = all"),
):
    """
    Subscribe to new-alert inserts. Clients receive JSON of the form:

        {"type": "alert", "alert": <full alert document>}
        {"type": "info", "message": "subscribed to N filters"}
        {"type": "error", "message": "..."}

    The connection lives until the client disconnects or the server shuts down.
    """
    await ws.accept()

    cat_filter: Set[str] = {c.strip() for c in categories.split(",") if c.strip()}
    sev_filter: Set[str] = {s.strip() for s in severities.split(",") if s.strip()}

    db = get_async_db()
    coll = db[COLL_ALERTS]

    match: dict = {"operationType": "insert"}
    if cat_filter:
        match["fullDocument.category"] = {"$in": list(cat_filter)}
    if sev_filter:
        match["fullDocument.severity"] = {"$in": list(sev_filter)}
    pipeline = [{"$match": match}]

    try:
        async with coll.watch(pipeline=pipeline) as stream:
            # Cursor is open NOW — sending the welcome message after the
            # `async with` enters means the client can rely on "any insert
            # made after this message will be delivered."
            await ws.send_json({
                "type": "info",
                "message": f"subscribed and ready; categories={list(cat_filter) or 'all'}, "
                           f"severities={list(sev_filter) or 'all'}",
            })
            async for change in stream:
                doc = change.get("fullDocument", {})
                try:
                    await ws.send_json({
                        "type": "alert",
                        "alert": _jsonify(doc),
                    })
                except WebSocketDisconnect:
                    break
                except Exception as e:
                    logger.warning("ws send failed: %s", e)
                    break
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.exception("change stream watch failed")
        try:
            await ws.send_json({"type": "error", "message": f"watch_failed: {e}"})
        except Exception:
            pass
    finally:
        try:
            await ws.close()
        except Exception:
            pass
