"""
Wipe all NetGuard collections (flows, alerts, model_runs, local_baseline)
and recreate them with their indexes. Use to start a clean testing
session. NetGuard should be stopped (or capture should be stopped) before
running this so flows aren't being inserted concurrently.

Usage:
    python scripts/reset_db.py            # wipe everything
    python scripts/reset_db.py --keep-models   # keep the model_runs registry
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

from app.db.connection import get_db
from app.db.schema import drop_all, bootstrap
from app.db.model_registry import ModelRegistry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-models", action="store_true",
                    help="Don't drop model_runs (model registry survives the wipe)")
    args = ap.parse_args()

    db = get_db()

    print("Before wipe:")
    for c in ["flows", "alerts", "model_runs", "local_baseline", "flow_feedback"]:
        if c in db.list_collection_names():
            print(f"  {c:<18} {db[c].estimated_document_count():>7} docs")

    # Snapshot model_runs if we're preserving it
    saved_runs = None
    if args.keep_models and "model_runs" in db.list_collection_names():
        saved_runs = list(db["model_runs"].find({}))
        print(f"\nPreserving {len(saved_runs)} model_runs docs")

    print("\nDropping all NetGuard collections...")
    drop_all(db)

    print("Bootstrapping fresh collections + indexes...")
    summary = bootstrap(db)
    print(f"  created collections: {len(summary['created_collections'])}")
    print(f"  indexes created:     {len(summary['indexes_created'])}")

    if saved_runs:
        db["model_runs"].insert_many(saved_runs)
        print(f"  restored model_runs: {len(saved_runs)}")
    else:
        print("\nRe-ingesting model_runs from disk metadata...")
        reg = ModelRegistry(db)
        res = reg.ingest_default_tracks()
        for track, ok in res.items():
            print(f"  Track {track}: {'ingested' if ok else 'no metadata found'}")

    print("\nAfter reset:")
    for c in ["flows", "alerts", "model_runs", "local_baseline", "flow_feedback"]:
        if c in db.list_collection_names():
            print(f"  {c:<18} {db[c].estimated_document_count():>7} docs")

    print("\nClean slate ready.")


if __name__ == "__main__":
    main()
