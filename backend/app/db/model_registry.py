"""
NetGuard - model_runs registry.

One document per trained model. Lets the dashboard and the report
compare Track A / B / C performance side-by-side without rerunning
anything. Loads the existing JSON metadata files we already produce
during training (`models_*/training_metadata.json`,
`models_*/metrics*.json`) and turns them into queryable BSON.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from app.db.connection import get_db
from app.db.schema import COLL_MODEL_RUNS

logger = logging.getLogger(__name__)

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
_DEFAULT_TRACKS = {
    "A": _BACKEND_DIR / "app" / "ml" / "models",
    "B": _BACKEND_DIR / "app" / "ml" / "models_b",
    "C": _BACKEND_DIR / "app" / "ml" / "models_c",
    "D": _BACKEND_DIR / "app" / "ml" / "models_d",
}


class ModelRegistry:
    """Read/write API over the model_runs collection."""

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()
        self.coll = self.db[COLL_MODEL_RUNS]

    # -------- ingest --------

    def ingest_track(self, track: str, models_dir: Path) -> dict | None:
        """
        Load training metadata + metrics for one track and upsert into
        model_runs. Returns the document on success, None if no metadata
        was found (track not yet trained).
        """
        meta_path = models_dir / "training_metadata.json"
        if not meta_path.exists():
            logger.info("Track %s metadata missing at %s — skipping ingest", track, meta_path)
            return None

        meta = json.loads(meta_path.read_text())
        doc: dict = {
            "_id": f"track_{track}",
            "track": track,
            "model_name": f"NetGuard-{track}",
            "trained_at": _parse_iso(meta.get("trained_at")),
            "models_dir": str(models_dir),
            "training_metadata": meta,
            "metrics": {},
            "ingested_at": datetime.now(timezone.utc),
        }

        # Pull every metrics JSON in the directory — one of: metrics.json,
        # metrics_binary.json, cv_metrics.json, metrics_holdout_2018.json,
        # metrics_cicids2018.json, metrics_cicids2018_holdout.json,
        # feature_importance.json, thresholds.json
        for jp in models_dir.glob("metrics*.json"):
            try:
                doc["metrics"][jp.stem] = json.loads(jp.read_text())
            except Exception as e:
                logger.warning("Failed to read %s: %s", jp, e)
        for jp in (models_dir / "cv_metrics.json",
                   models_dir / "best_params.json",
                   models_dir / "thresholds.json",
                   models_dir / "feature_importance.json"):
            if jp.exists():
                try:
                    doc["metrics"][jp.stem] = json.loads(jp.read_text())
                except Exception as e:
                    logger.warning("Failed to read %s: %s", jp, e)

        self.coll.update_one({"_id": doc["_id"]}, {"$set": doc}, upsert=True)
        logger.info("Ingested track %s into model_runs (%d metric files)",
                    track, len(doc["metrics"]))
        return doc

    def ingest_default_tracks(self) -> dict[str, bool]:
        """Ingest every standard NetGuard track that's been trained on this machine."""
        return {
            t: (self.ingest_track(t, p) is not None)
            for t, p in _DEFAULT_TRACKS.items()
        }

    # -------- queries --------

    def all_tracks(self) -> list[dict]:
        return list(self.coll.find({"track": {"$exists": True}}).sort("trained_at", 1))

    def get_track(self, track: str) -> dict | None:
        return self.coll.find_one({"_id": f"track_{track}"})

    def comparison_table(self) -> list[dict]:
        """
        Aggregation: side-by-side comparison row per track of the most-
        relevant headline numbers. Drives the dashboard's "model comparison"
        panel and the report's summary table.

        Track A/B/C have a `metrics.json` on disk that the registry ingests
        as `metrics.metrics`. Track D's training script writes validation
        gates into `training_metadata.validation` instead — we surface those
        fields here too so the same dashboard component can render any track.
        """
        pipeline = [
            {"$match": {"track": {"$exists": True}}},
            {"$project": {
                "track": 1,
                "trained_at": 1,
                "n_features": "$training_metadata.n_features",
                "n_classes": "$training_metadata.n_classes",
                "tagline": "$training_metadata.comment",
                "trained_runtime_seconds": "$training_metadata.runtime_seconds",
                # ---- Track A / B / C: from metrics.json ----
                "xgboost_acc_indist":       "$metrics.metrics.xgboost.accuracy",
                "xgboost_f1_macro_indist":  "$metrics.metrics.xgboost.f1_macro",
                "xgboost_f1_binary_indist": "$metrics.metrics.xgboost.f1_binary_collapsed",
                "xgboost_f1_binary_2018":   "$metrics.metrics_cicids2018.multiclass.xgboost.f1_binary_collapsed",
                "xgboost_acc_2018":         "$metrics.metrics_cicids2018.multiclass.xgboost.accuracy",
                "binary_recall_indist":     "$metrics.metrics_binary.xgboost_binary.recall",
                "binary_precision_indist":  "$metrics.metrics_binary.xgboost_binary.precision",
                # ---- Track D: from training_metadata.validation ----
                "v1_indist_attack_f1":    "$training_metadata.validation.V1_indist_f1_macro_attacks",
                "v2_2018_binary_f1":      "$training_metadata.validation.V2_2018_binary_f1",
                "v3_home_fp_rate":        "$training_metadata.validation.V3_home_fp_rate",
                "v4_portscan_recall":     "$training_metadata.validation.V4_portscan_recall",
                "v5_ddos_recall":         "$training_metadata.validation.V5_ddos_recall",
                "v6_inference_p99_ms":    "$training_metadata.validation.V6_inference_p99_ms",
                "v7_ece":                 "$training_metadata.validation.V7_ece",
                "validation_passed":      "$training_metadata.validation.validation_passed",
                "per_class_metrics":      "$training_metadata.validation.per_class_metrics",
                "_id": 0,
            }},
            {"$sort": {"track": 1}},
        ]
        return list(self.coll.aggregate(pipeline))


def _parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
