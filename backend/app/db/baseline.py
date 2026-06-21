"""
NetGuard - adaptive K-Means anomaly baseline.

This is the load-bearing-for-ML role of MongoDB.

The K-Means anomaly threshold computed at training time (`models_c/
thresholds.json`) reflects the lab's benign traffic distribution. On
real home/SMB networks that distribution is *different*: empirically
~28% of normal browsing flows hit p99 of the lab distribution
(see journal 009).

This module computes an **adaptive baseline** by:
    1. Pulling recent confirmed-benign K-Means distances from the
       `flows` collection (filtered to `category == BENIGN AND
       binary_attack_prob < 0.2` — high-confidence benign only)
    2. Computing the live p95 / p99 / p99.9 percentiles of THAT
       distribution
    3. Upserting them to `local_baseline` as a singleton document
       keyed by "kmeans_anomaly"
    4. The InferenceEngine reads this document at startup and on a
       periodic refresh — using the live thresholds instead of the
       lab-trained ones.

A scheduled task in the flow processor calls `update()` every N
seconds (default 5 min, configurable). Until enough live benign
samples exist (default 200), the function is a no-op so we don't
override good thresholds with statistically-sketchy ones.

Why this matters in viva terms: it converts the K-Means signal from
"useless on real traffic" (28% FP per journal 009) to "actually
adaptive to the deployment environment" without any retraining of
the model itself. The supervised models stay stable; only the
unsupervised novelty threshold adapts.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

import numpy as np

from app.db.connection import get_db
from app.db.flow_store import FlowStore
from app.db.schema import COLL_BASELINE

logger = logging.getLogger(__name__)


BASELINE_KEY = "kmeans_anomaly"

# Don't update the baseline until we have at least this many live benign
# samples. Below this, the percentile estimates are too noisy to trust.
MIN_SAMPLES_FOR_BASELINE = 200


@dataclass
class BaselineSnapshot:
    """Result of a baseline update — useful for logging and the dashboard."""
    n_samples: int
    median: float
    p95: float
    p99: float
    p999: float
    updated: bool
    skipped_reason: str | None = None


class BaselineStore:
    """Read/write API for the local_baseline collection."""

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()
        self.coll = self.db[COLL_BASELINE]

    def get(self, key: str = BASELINE_KEY) -> dict | None:
        return self.coll.find_one({"_id": key})

    def update(
        self,
        key: str = BASELINE_KEY,
        flow_store: FlowStore | None = None,
        window_seconds: int = 600,
        max_samples: int = 5000,
        min_samples: int = MIN_SAMPLES_FOR_BASELINE,
    ) -> BaselineSnapshot:
        """
        Recompute the K-Means baseline from recent confirmed-benign flows.

        Skipped (no DB write) if fewer than `min_samples` live benign
        flows are available — the trained-on-lab threshold remains in
        force until the system has seen enough local traffic.
        """
        fs = flow_store or FlowStore(self.db)
        distances = fs.benign_kmeans_distances(
            n_seconds=window_seconds,
            max_samples=max_samples,
        )
        if len(distances) < min_samples:
            return BaselineSnapshot(
                n_samples=len(distances),
                median=0.0, p95=0.0, p99=0.0, p999=0.0,
                updated=False,
                skipped_reason=f"only {len(distances)} benign samples in last "
                               f"{window_seconds}s; need >= {min_samples}",
            )

        arr = np.asarray(distances, dtype=np.float64)
        median = float(np.median(arr))
        p95 = float(np.percentile(arr, 95))
        p99 = float(np.percentile(arr, 99))
        p999 = float(np.percentile(arr, 99.9))

        self.coll.update_one(
            {"_id": key},
            {"$set": {
                "_id": key,
                "updated_at": datetime.now(timezone.utc),
                "n_samples": len(distances),
                "window_seconds": window_seconds,
                "median": round(median, 6),
                "p95": round(p95, 6),
                "p99": round(p99, 6),
                "p999": round(p999, 6),
                "stats": {
                    "mean": round(float(arr.mean()), 6),
                    "std": round(float(arr.std()), 6),
                    "min": round(float(arr.min()), 6),
                    "max": round(float(arr.max()), 6),
                },
            }},
            upsert=True,
        )
        logger.info(
            "Baseline updated: %d samples, p95=%.4f, p99=%.4f, p999=%.4f",
            len(distances), p95, p99, p999,
        )
        return BaselineSnapshot(
            n_samples=len(distances),
            median=median, p95=p95, p99=p99, p999=p999,
            updated=True,
        )

    def get_live_threshold(
        self, mode: str = "p99", fallback: float | None = None,
    ) -> float | None:
        """
        Return the live anomaly threshold for the given mode, or
        fallback if no baseline has been computed yet.
        """
        doc = self.get()
        if doc is None or mode not in doc:
            return fallback
        return float(doc[mode])
