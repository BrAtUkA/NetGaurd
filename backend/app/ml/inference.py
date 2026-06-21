"""
NetGuard - InferenceEngine: live per-flow classification + alerting.

Glues every piece we've built into one runtime:

    flow object  ──►  FlowAdapter.flow_to_feature_vector()
                 ──►  imputer.transform()
                 ──►  scaler.transform()
                 ──►  ┌─ xgb_multi.predict_proba()    ─┐
                      │  xgb_binary.predict_proba()    │
                      └─ kmeans.transform().min(axis=1)┘
                 ──►  isotonic calibrators
                 ──►  hybrid decision rule (per-class thresholds, binary gate, anomaly)
                 ──►  Alert  |  None

Public API:
    engine = InferenceEngine.from_default_models()
    alert  = engine.classify(nflow_or_mock)            # live / single
    alerts = engine.classify_batch(list_of_flows)      # vectorized
    alert  = engine.classify_feature_dict(feats, ...)  # replay (CSV row)

Run as a script for a smoke test:
    python backend/app/ml/inference.py                          # mock smoke
    python backend/app/ml/inference.py --interface "Ethernet"   # live
    python backend/app/ml/inference.py --pcap path/to.pcap      # offline
    python backend/app/ml/inference.py --replay-csv path/to.csv # CSV replay
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Iterable

# UTF-8 stdout on Windows
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import joblib
import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

from app.capture.flow_adapter import FlowAdapter, MockNFlow  # noqa: E402
from app.security.mitre_mapping import (  # noqa: E402
    MitreEntry, Severity, get_mitre_entry,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_ML_ROOT = _BACKEND_DIR / "app" / "ml"


def resolve_models_dir(track: str | None = None) -> Path:
    """
    Pick the models directory at startup.

    Resolution order:
        1. Explicit `track` argument: 'c' -> models_c, 'd' -> models_d, etc.
        2. NETGUARD_TRACK env var (lowercased), e.g. NETGUARD_TRACK=d
        3. Prefer 'd' if backend/app/ml/models_d/ has training_metadata.json
           (i.e. Track D is fully trained and validated)
        4. Fallback: 'c' (Track C is the historical production model)

    Returns the absolute Path. Raises FileNotFoundError if the chosen
    directory doesn't exist.
    """
    import os
    if track is None:
        track = os.environ.get("NETGUARD_TRACK")
    if track:
        track = track.lower().strip()
        candidate = _ML_ROOT / f"models_{track}"
        if not candidate.exists():
            raise FileNotFoundError(
                f"NETGUARD_TRACK={track} but {candidate} does not exist"
            )
        return candidate
    # Auto-select: Track D if fully trained, else Track C
    candidate_d = _ML_ROOT / "models_d"
    if (candidate_d / "training_metadata.json").exists():
        # Only switch to D if its training actually passed validation gates
        try:
            meta = json.loads((candidate_d / "training_metadata.json").read_text())
            if meta.get("validation", {}).get("validation_passed", False):
                return candidate_d
        except Exception:
            pass
    return _ML_ROOT / "models_c"


# Resolved once at import time; capture_subprocess can override per process
# via NETGUARD_TRACK env var or by passing models_dir to the constructor.
DEFAULT_MODELS_DIR = resolve_models_dir()

# IANA protocol numbers we'll show as names; everything else stringifies the int.
_PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}


# ---------------------------------------------------------------------------
# Alert structure
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    """
    Canonical per-flow alert. Encoded once here, consumed by:
      - the FastAPI WebSocket broadcaster
      - the MongoDB persistence layer
      - the React dashboard's alert panel
    """
    # ---- Identity & time ----
    timestamp_ms: int
    flow_id: str               # human-readable "src:sport -> dst:dport / proto"
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol_num: int
    protocol_name: str

    # ---- Decision ----
    category: str              # "DoS", "DDoS", "ANOMALY", "UNKNOWN_ATTACK", etc.
    severity: str              # LOW / MEDIUM / HIGH / CRITICAL
    decision_signal: str       # "binary+category" | "binary_only" |
                               # "binary+infiltration_unconfirmed" |
                               # "kmeans_anomaly"
    confidence: float          # calibrated, [0, 1]

    # ---- Forensic detail ----
    binary_attack_prob: float
    multiclass_probs: dict[str, float]
    kmeans_distance: float
    is_anomaly: bool

    # ---- MITRE mapping ----
    mitre_tactic: str | None
    mitre_technique_id: str | None
    mitre_technique_name: str | None
    mitre_description: str
    mitre_reference_url: str | None

    # ---- Selected flow stats (forensic panel) ----
    flow_stats: dict = field(default_factory=dict)

    def to_mongo_dict(self) -> dict:
        """Document shape for MongoDB insertion. Same as asdict for now —
        kept as its own method so we can rename/reshape for the DB layer
        without changing the dataclass contract."""
        return asdict(self)

    def is_attack(self) -> bool:
        return self.category != "BENIGN"


# ---------------------------------------------------------------------------
# Inference engine
# ---------------------------------------------------------------------------

class InferenceEngine:
    """
    Synchronous classification engine. Thread-safe for predict (after fit),
    so the FastAPI layer can call from a worker thread via asyncio.to_thread.

    The engine is constructed once at startup, owns all loaded artifacts,
    and is reused for every flow.
    """

    def __init__(
        self,
        models_dir: Path,
        binary_threshold: float | None = None,
        anomaly_threshold: float | None = None,
        anomaly_mode: str = "p99",  # "p95" (5% benign FP) or "p99" (1% benign FP)
        anomaly_alerts_enabled: bool = False,  # K-Means-only alerts disabled by default
        per_class_threshold_overrides: dict[str, float] | None = None,
        binary_mode: str = "f1_optimal",  # or "high_precision"
        enable_context_tracker: bool | None = None,
    ):
        """
        Args (Track-D additions):
            enable_context_tracker:
                If None, auto-detect from feature_names.json. If the model
                expects features prefixed with `ctx_` or `is_internal_to_internal`
                / `is_outbound_to_internet`, those are FlowContextTracker
                features and the tracker must be enabled. Pass True/False to
                override the auto-detect (e.g. for testing).
        """
        self.models_dir = Path(models_dir)
        if not self.models_dir.exists():
            raise FileNotFoundError(f"models_dir not found: {self.models_dir}")

        # Inference contract
        self.feature_names: list[str] = json.loads(
            (self.models_dir / "feature_names.json").read_text()
        )
        self.class_names: list[str] = json.loads(
            (self.models_dir / "class_names.json").read_text()
        )
        self.constant_cols: list[str] = json.loads(
            (self.models_dir / "constant_cols.json").read_text()
        )
        self.benign_idx = self.class_names.index("BENIGN")

        # Sklearn / XGBoost artifacts
        self.imputer = joblib.load(self.models_dir / "imputer.joblib")
        self.scaler = joblib.load(self.models_dir / "scaler.joblib")
        self.kmeans = joblib.load(self.models_dir / "kmeans.joblib")
        self.xgb_multi = joblib.load(self.models_dir / "xgboost.joblib")
        self.xgb_binary = joblib.load(self.models_dir / "xgboost_binary.joblib")

        # Calibrators (per-class isotonic + binary). May be None for classes
        # with too few positives in calib slice; those fall back to identity.
        cal_path = self.models_dir / "calibrators.joblib"
        self.calibrators: dict = (
            joblib.load(cal_path) if cal_path.exists() else {}
        )

        # Thresholds
        thresh_path = self.models_dir / "thresholds.json"
        if thresh_path.exists():
            self._thresh_doc = json.loads(thresh_path.read_text())
        else:
            logger.warning(
                "thresholds.json not found in %s — falling back to 0.5 defaults",
                self.models_dir,
            )
            self._thresh_doc = {}

        # Resolve operating points (allow overrides at construction time)
        self.binary_mode = binary_mode
        self.binary_threshold = (
            binary_threshold
            if binary_threshold is not None
            else self._thresh_doc.get("binary", {}).get(binary_mode, {}).get("threshold", 0.5)
        )
        # K-Means anomaly threshold — used for the `is_anomaly` metadata flag
        # on every alert (so dashboards/forensics can see novelty), and
        # optionally to fire stand-alone ANOMALY alerts when
        # `anomaly_alerts_enabled=True`.
        #
        # Empirical note: K-Means trained on CICIDS lab benign flags ~28-33%
        # of real home-network traffic as "anomalous" even at p99. The lab
        # benign manifold simply doesn't match modern home traffic. So K-Means-
        # only alerts are DISABLED by default. The distance score stays in
        # alert metadata as a forensic signal; the dashboard can render
        # anomaly rate over time as a novelty heat-map without forcing every
        # novel flow into an alert.
        self.anomaly_alerts_enabled = anomaly_alerts_enabled
        if anomaly_threshold is not None:
            self.anomaly_threshold = anomaly_threshold
        else:
            self.anomaly_threshold = self._thresh_doc.get("kmeans_anomaly", {}).get(
                anomaly_mode, float("inf")
            )

        # Per-class thresholds with optional overrides
        per_class = self._thresh_doc.get("per_class", {})
        self.per_class_threshold: dict[str, float] = {}
        for cname in self.class_names:
            self.per_class_threshold[cname] = per_class.get(cname, {}).get("threshold", 0.5)
        if per_class_threshold_overrides:
            self.per_class_threshold.update(per_class_threshold_overrides)

        # Adapter
        self.adapter = FlowAdapter(
            feature_names=self.feature_names,
            constant_cols=self.constant_cols,
        )

        # Cached per-class calibrators in class-index order for batch speed
        self._cal_per_class = [
            self.calibrators.get(cname) for cname in self.class_names
        ]
        self._cal_binary = self.calibrators.get("__binary__")

        # Context tracker — auto-detect from feature_names. Models trained
        # with Track D have ctx_* / is_* features that must be computed by
        # the FlowContextTracker at inference time.
        if enable_context_tracker is None:
            enable_context_tracker = any(
                name.startswith("ctx_") or name in (
                    "is_internal_to_internal", "is_outbound_to_internet",
                )
                for name in self.feature_names
            )
        if enable_context_tracker:
            # Local import — avoids a top-level circular import via processing/
            from app.processing.flow_context import (
                FlowContextTracker, CONTEXT_FEATURE_NAMES,
            )
            self.context_tracker = FlowContextTracker()
            self.context_feature_names = set(CONTEXT_FEATURE_NAMES)
            # Verify the model's feature_names actually include the ctx set
            missing = self.context_feature_names - set(self.feature_names)
            if missing:
                logger.warning(
                    "Model's feature_names is missing expected ctx features: %s",
                    sorted(missing),
                )
        else:
            self.context_tracker = None
            self.context_feature_names = set()

        logger.info(
            "InferenceEngine loaded: %d features, %d classes, "
            "binary_threshold=%.3f, anomaly_threshold=%.4f, context_tracker=%s",
            len(self.feature_names), len(self.class_names),
            self.binary_threshold, self.anomaly_threshold,
            "ON" if self.context_tracker is not None else "off",
        )

    @classmethod
    def from_default_models(cls, **kwargs) -> "InferenceEngine":
        return cls(models_dir=DEFAULT_MODELS_DIR, **kwargs)

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    def classify(self, flow: Any) -> Alert | None:
        """
        Classify a single NFStream-shaped flow object.
        Returns Alert (alert fired) or None (clean benign).
        """
        feature_dict, identity, flow_stats = self._build_input(flow)
        feature_vec = self.adapter.to_feature_vector(feature_dict)
        alert, _scores = self._predict_one(feature_vec, identity, flow_stats)
        return alert

    def classify_with_scores(self, flow: Any) -> tuple[Alert | None, dict]:
        """
        Classify and return BOTH the alert (or None) and the raw model
        scores. Used by the production capture loop so the flows
        collection can record the model's actual output on every flow,
        not placeholder values when no alert fires. The scores dict has:
            { "pred_class": str, "confidence": float, "binary_attack_prob": float,
              "kmeans_distance": float, "is_anomaly": bool,
              "multiclass_probs": {cls: prob, ...} }
        """
        feature_dict, identity, flow_stats = self._build_input(flow)
        feature_vec = self.adapter.to_feature_vector(feature_dict)
        return self._predict_one(feature_vec, identity, flow_stats)

    def _build_input(self, flow: Any) -> tuple[dict, dict, dict]:
        """Extract everything we need from a flow object:
            - feature_dict:  CIC features (from adapter) + ctx features (from tracker)
            - identity:      src/dst tuple + timestamp_ms
            - flow_stats:    forensic stats subset

        If Track D's context tracker is loaded, this also calls
        tracker.observe(...) to update rolling state and adds the 10 ctx
        features to the feature_dict.
        """
        feature_dict = self.adapter.flow_to_features(flow)
        identity = self._extract_identity(flow)
        flow_stats = self._extract_flow_stats(flow, feature_dict)
        if self.context_tracker is not None:
            ctx = self.context_tracker.observe(
                src_ip=identity.get("src_ip", "0.0.0.0"),
                dst_ip=identity.get("dst_ip", "0.0.0.0"),
                src_port=int(identity.get("src_port", 0)),
                dst_port=int(identity.get("dst_port", 0)),
                timestamp_ms=int(identity.get("timestamp_ms", 0)),
                packets=int(flow_stats.get("total_packets", 0)),
                bytes_=int(flow_stats.get("total_bytes", 0)),
            )
            feature_dict.update(ctx)
        return feature_dict, identity, flow_stats

    def classify_feature_dict(
        self,
        feature_dict: dict[str, float],
        identity: dict | None = None,
        flow_stats: dict | None = None,
        timestamp_ms: int | None = None,
    ) -> Alert | None:
        """
        Classify when we have a feature dict instead of a flow object
        (e.g. CSV replay). `identity` may be None — we'll use synthetic IDs.

        Track-D behavior: if the engine has a context tracker, we call
        tracker.observe(...) from the supplied identity + flow_stats so
        ctx features get computed. Replayed rows passed in chronological
        order produce the same ctx feature values they'd see in
        production. If identity is None, ctx features fall back to zeros
        (caller's responsibility to provide identity for Track D).
        """
        if identity is None:
            identity = {
                "src_ip": "0.0.0.0", "src_port": 0,
                "dst_ip": "0.0.0.0", "dst_port": 0,
                "protocol_num": 0, "timestamp_ms": timestamp_ms or int(time.time() * 1000),
            }
        else:
            identity = {**identity}  # don't mutate caller's
            identity.setdefault("timestamp_ms", int(time.time() * 1000))
        flow_stats = flow_stats or {}

        # Track D path: refresh ctx features via tracker
        if self.context_tracker is not None:
            ctx = self.context_tracker.observe(
                src_ip=identity.get("src_ip", "0.0.0.0"),
                dst_ip=identity.get("dst_ip", "0.0.0.0"),
                src_port=int(identity.get("src_port", 0)),
                dst_port=int(identity.get("dst_port", 0)),
                timestamp_ms=int(identity.get("timestamp_ms", 0)),
                packets=int(flow_stats.get("total_packets", 0)),
                bytes_=int(flow_stats.get("total_bytes", 0)),
            )
            feature_dict = {**feature_dict, **ctx}

        feature_vec = self.adapter.to_feature_vector(feature_dict)
        alert, _scores = self._predict_one(feature_vec, identity, flow_stats)
        return alert

    def classify_batch(self, flows: list[Any]) -> list[Alert | None]:
        """
        Vectorized inference over many flows. Used by replay mode and any
        offline batch evaluation. Returns list-aligned Alert/None.
        """
        if not flows:
            return []
        feature_dicts = [self.adapter.flow_to_features(f) for f in flows]
        identities = [self._extract_identity(f) for f in flows]
        stats = [self._extract_flow_stats(f, fd) for f, fd in zip(flows, feature_dicts)]

        X = np.stack(
            [self.adapter.to_feature_vector(fd) for fd in feature_dicts], axis=0,
        )
        return self._predict_batch(X, identities, stats)

    # -----------------------------------------------------------------------
    # Single-flow internal path
    # -----------------------------------------------------------------------

    def _predict_one(
        self,
        feature_vec: np.ndarray,
        identity: dict,
        flow_stats: dict,
    ) -> tuple[Alert | None, dict]:
        """Returns (alert_or_none, scores_dict). The scores reflect the
        raw model output for this flow regardless of whether an alert
        was emitted — used by the flow_store to record the model's
        actual judgment on every flow, not just the alerting ones."""
        X = feature_vec.reshape(1, -1)
        X = self.imputer.transform(X)
        X = self.scaler.transform(X)

        # Multi-class probs
        raw_probs = self.xgb_multi.predict_proba(X)[0]
        cal_probs = self._calibrate_multi(raw_probs)
        pred_idx = int(np.argmax(cal_probs))
        pred_class = self.class_names[pred_idx]
        confidence = float(cal_probs[pred_idx])

        # Binary gate
        raw_binary = float(self.xgb_binary.predict_proba(X)[0, 1])
        cal_binary = self._calibrate_binary(raw_binary)

        # Anomaly distance
        kmeans_dist = float(self.kmeans.transform(X).min(axis=1)[0])
        is_anomaly = kmeans_dist >= self.anomaly_threshold

        scores = {
            "pred_class": pred_class,
            "confidence": confidence,
            "binary_attack_prob": cal_binary,
            "kmeans_distance": kmeans_dist,
            "is_anomaly": is_anomaly,
            "multiclass_probs": {
                self.class_names[i]: round(float(cal_probs[i]), 6)
                for i in range(len(self.class_names))
            },
        }

        alert = self._decide(
            pred_class=pred_class,
            confidence=confidence,
            cal_probs=cal_probs,
            cal_binary=cal_binary,
            kmeans_dist=kmeans_dist,
            is_anomaly=is_anomaly,
            identity=identity,
            flow_stats=flow_stats,
        )
        return alert, scores

    # -----------------------------------------------------------------------
    # Batched internal path
    # -----------------------------------------------------------------------

    def _predict_batch(
        self,
        X: np.ndarray,
        identities: list[dict],
        flow_stats: list[dict],
    ) -> list[Alert | None]:
        X = self.imputer.transform(X)
        X = self.scaler.transform(X)

        raw_multi = self.xgb_multi.predict_proba(X)
        cal_multi = self._calibrate_multi_batch(raw_multi)
        pred_idx = np.argmax(cal_multi, axis=1)

        raw_bin = self.xgb_binary.predict_proba(X)[:, 1]
        cal_bin = self._calibrate_binary_batch(raw_bin)

        kmeans_dist = self.kmeans.transform(X).min(axis=1)
        is_anomaly = kmeans_dist >= self.anomaly_threshold

        out: list[Alert | None] = []
        for i in range(len(X)):
            out.append(self._decide(
                pred_class=self.class_names[int(pred_idx[i])],
                confidence=float(cal_multi[i, pred_idx[i]]),
                cal_probs=cal_multi[i],
                cal_binary=float(cal_bin[i]),
                kmeans_dist=float(kmeans_dist[i]),
                is_anomaly=bool(is_anomaly[i]),
                identity=identities[i],
                flow_stats=flow_stats[i],
            ))
        return out

    # -----------------------------------------------------------------------
    # The hybrid decision rule
    # -----------------------------------------------------------------------

    def _decide(
        self,
        pred_class: str,
        confidence: float,
        cal_probs: np.ndarray,
        cal_binary: float,
        kmeans_dist: float,
        is_anomaly: bool,
        identity: dict,
        flow_stats: dict,
    ) -> Alert | None:
        """
        Hybrid decision rule. See journal 006 §"Hybrid decision rule".

        Order of checks:
          1. Binary gate fires?  → look at multi-class category
              a. Category passes its threshold?
                 - If Infiltration: also require K-Means anomaly (cross-signal)
                 - Otherwise: emit categorized alert
              b. Category fails threshold? → UNKNOWN_ATTACK
          2. Binary quiet but K-Means says anomalous? → ANOMALY (low severity)
          3. All quiet? → None (clean benign)
        """
        # Snapshot the multi-class probs as a name->prob dict for the alert.
        probs_dict = {
            self.class_names[i]: round(float(cal_probs[i]), 6)
            for i in range(len(self.class_names))
        }

        # ---------- Case A: binary gate fires ----------
        if cal_binary >= self.binary_threshold:
            cat_threshold = self.per_class_threshold.get(pred_class, 0.5)

            if pred_class != "BENIGN" and confidence >= cat_threshold:
                # Special: Infiltration needs cross-signal confirmation
                if pred_class == "Infiltration" and not is_anomaly:
                    return self._make_alert(
                        category="UNKNOWN_ATTACK",
                        confidence=confidence,
                        decision_signal="binary+infiltration_unconfirmed",
                        cal_binary=cal_binary,
                        probs_dict=probs_dict,
                        kmeans_dist=kmeans_dist,
                        is_anomaly=is_anomaly,
                        identity=identity,
                        flow_stats=flow_stats,
                    )
                return self._make_alert(
                    category=pred_class,
                    confidence=confidence,
                    decision_signal="binary+category",
                    cal_binary=cal_binary,
                    probs_dict=probs_dict,
                    kmeans_dist=kmeans_dist,
                    is_anomaly=is_anomaly,
                    identity=identity,
                    flow_stats=flow_stats,
                )

            # Binary fired but category attribution too weak → UNKNOWN_ATTACK
            return self._make_alert(
                category="UNKNOWN_ATTACK",
                confidence=cal_binary,  # use binary gate's confidence here
                decision_signal="binary_only",
                cal_binary=cal_binary,
                probs_dict=probs_dict,
                kmeans_dist=kmeans_dist,
                is_anomaly=is_anomaly,
                identity=identity,
                flow_stats=flow_stats,
            )

        # ---------- Case B: binary quiet, anomaly score fires ----------
        # K-Means trained on lab benign is too noisy on real cross-distribution
        # traffic (see __init__ docstring). Anomaly-only alerts are gated
        # behind the explicit anomaly_alerts_enabled flag.
        if is_anomaly and self.anomaly_alerts_enabled:
            return self._make_alert(
                category="ANOMALY",
                confidence=self._anomaly_confidence(kmeans_dist),
                decision_signal="kmeans_anomaly",
                cal_binary=cal_binary,
                probs_dict=probs_dict,
                kmeans_dist=kmeans_dist,
                is_anomaly=is_anomaly,
                identity=identity,
                flow_stats=flow_stats,
            )

        # ---------- Case C: clean benign ----------
        return None

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    def _make_alert(
        self,
        category: str,
        confidence: float,
        decision_signal: str,
        cal_binary: float,
        probs_dict: dict[str, float],
        kmeans_dist: float,
        is_anomaly: bool,
        identity: dict,
        flow_stats: dict,
    ) -> Alert:
        mitre = get_mitre_entry(category)
        return Alert(
            timestamp_ms=int(identity.get("timestamp_ms", int(time.time() * 1000))),
            flow_id=self._format_flow_id(identity),
            src_ip=identity.get("src_ip", "0.0.0.0"),
            src_port=int(identity.get("src_port", 0)),
            dst_ip=identity.get("dst_ip", "0.0.0.0"),
            dst_port=int(identity.get("dst_port", 0)),
            protocol_num=int(identity.get("protocol_num", 0)),
            protocol_name=_PROTOCOL_NAMES.get(int(identity.get("protocol_num", 0)),
                                              str(identity.get("protocol_num", 0))),
            category=category,
            severity=mitre.severity,
            decision_signal=decision_signal,
            confidence=round(float(confidence), 6),
            binary_attack_prob=round(float(cal_binary), 6),
            multiclass_probs=probs_dict,
            kmeans_distance=round(float(kmeans_dist), 6),
            is_anomaly=bool(is_anomaly),
            mitre_tactic=mitre.tactic,
            mitre_technique_id=mitre.technique_id,
            mitre_technique_name=mitre.technique_name,
            mitre_description=mitre.description,
            mitre_reference_url=mitre.reference_url,
            flow_stats=flow_stats,
        )

    def _calibrate_multi(self, raw: np.ndarray) -> np.ndarray:
        """Apply isotonic calibration class-wise; renormalise to sum to 1."""
        out = np.empty_like(raw)
        for i, ir in enumerate(self._cal_per_class):
            out[i] = ir.predict([raw[i]])[0] if ir is not None else raw[i]
        s = out.sum()
        return out / s if s > 0 else raw

    def _calibrate_multi_batch(self, raw: np.ndarray) -> np.ndarray:
        out = np.empty_like(raw)
        for c, ir in enumerate(self._cal_per_class):
            out[:, c] = ir.predict(raw[:, c]) if ir is not None else raw[:, c]
        sums = out.sum(axis=1, keepdims=True)
        sums[sums <= 0] = 1.0
        return out / sums

    def _calibrate_binary(self, raw: float) -> float:
        if self._cal_binary is None:
            return raw
        return float(self._cal_binary.predict([raw])[0])

    def _calibrate_binary_batch(self, raw: np.ndarray) -> np.ndarray:
        if self._cal_binary is None:
            return raw
        return self._cal_binary.predict(raw)

    def _anomaly_confidence(self, dist: float) -> float:
        """
        Map K-Means distance to a 0-1 confidence:
          - at p95 threshold → 0.5
          - at p99 threshold → 0.9
          - linearly clipped to [0, 1] beyond
        """
        p95 = self._thresh_doc.get("kmeans_anomaly", {}).get("p95", self.anomaly_threshold)
        p99 = self._thresh_doc.get("kmeans_anomaly", {}).get("p99", p95 * 1.5)
        if p99 <= p95:
            return 0.5
        # Linear interpolation between (p95, 0.5) and (p99, 0.9)
        v = 0.5 + 0.4 * (dist - p95) / (p99 - p95)
        return float(max(0.0, min(1.0, v)))

    @staticmethod
    def _extract_identity(flow: Any) -> dict:
        """Pull the 5-tuple + last-seen timestamp from an NFStream-shaped flow."""
        return {
            "src_ip": getattr(flow, "src_ip", "0.0.0.0"),
            "src_port": int(getattr(flow, "src_port", 0)),
            "dst_ip": getattr(flow, "dst_ip", "0.0.0.0"),
            "dst_port": int(getattr(flow, "dst_port", 0)),
            "protocol_num": int(getattr(flow, "protocol", 0)),
            "timestamp_ms": int(getattr(flow, "bidirectional_last_seen_ms",
                                        int(time.time() * 1000))),
        }

    @staticmethod
    def _extract_flow_stats(flow: Any, feature_dict: dict[str, float]) -> dict:
        """Subset of stats useful for the alert detail panel."""
        return {
            "duration_ms": float(getattr(flow, "bidirectional_duration_ms", 0)),
            "total_packets": int(getattr(flow, "bidirectional_packets", 0)),
            "total_bytes": int(getattr(flow, "bidirectional_bytes", 0)),
            "fwd_packets": int(getattr(flow, "src2dst_packets", 0)),
            "bwd_packets": int(getattr(flow, "dst2src_packets", 0)),
            "syn_count": int(feature_dict.get("SYN Flag Count", 0)),
            "rst_count": int(feature_dict.get("RST Flag Count", 0)),
            "fin_count": int(feature_dict.get("FIN Flag Count", 0)),
        }

    @staticmethod
    def _format_flow_id(identity: dict) -> str:
        proto = _PROTOCOL_NAMES.get(int(identity.get("protocol_num", 0)),
                                    str(identity.get("protocol_num", 0)))
        return (f"{identity.get('src_ip', '?')}:{identity.get('src_port', 0)} -> "
                f"{identity.get('dst_ip', '?')}:{identity.get('dst_port', 0)} / {proto}")


# ===========================================================================
# Smoke-test CLI
# ===========================================================================

def _print_alert(a: Alert | None) -> None:
    if a is None:
        return
    sev_pad = a.severity.ljust(8)
    print(f"  [{sev_pad}] {a.category:<16} conf={a.confidence:.3f}  "
          f"signal={a.decision_signal:<32}  {a.flow_id}")
    if a.mitre_technique_id:
        print(f"            MITRE: {a.mitre_tactic} / {a.mitre_technique_id} "
              f"({a.mitre_technique_name})")


def _smoke_mock(engine: InferenceEngine) -> int:
    print("\n" + "=" * 76)
    print(" MOCK SMOKE TEST".center(76))
    print("=" * 76)

    # 1. A "benign" looking mock flow
    benign = MockNFlow()
    a = engine.classify(benign)
    print(f"\n  benign mock:   {'(no alert — clean)' if a is None else 'ALERT'}")
    _print_alert(a)

    # 2. A mock flow with attack-ish features (lots of SYNs, short packets)
    attack = MockNFlow(
        src2dst_packets=200, dst2src_packets=2,
        src2dst_bytes=8000, dst2src_bytes=80,
        bidirectional_packets=202, bidirectional_bytes=8080,
        bidirectional_syn_packets=200, src2dst_syn_packets=200,
        bidirectional_duration_ms=500.0,
        bidirectional_min_ps=40, bidirectional_max_ps=60,
        bidirectional_mean_ps=40, bidirectional_stddev_ps=2,
        src2dst_min_ps=40, src2dst_max_ps=60,
        src2dst_mean_ps=40, src2dst_stddev_ps=2,
        dst_port=22, protocol=6,  # SSH brute-force-shaped
    )
    a = engine.classify(attack)
    print(f"\n  attack-ish mock (SYN-flood-shaped to port 22):")
    _print_alert(a) if a else print("  (no alert — model said benign)")

    print("\n" + "=" * 76)
    return 0


def _live(engine: InferenceEngine, interface: str, duration: int) -> int:
    print("\n" + "=" * 76)
    print(f" LIVE INFERENCE on {interface!r}".center(76))
    print("=" * 76)
    from app.capture._npcap_setup import ensure_npcap_dll_path, resolve_interface
    ensure_npcap_dll_path()
    try:
        from nfstream import NFStreamer
        from app.capture.nfstream_plugins import get_netguard_plugins
    except ImportError as e:
        print(f"  FAIL — NFStream not importable: {e}")
        return 1

    try:
        npf = resolve_interface(interface)
    except ValueError as e:
        print(f"  FAIL — {e}")
        return 1

    print(f"  Source: {interface!r} -> {npf}")
    print(f"  Cap: {duration}s, plugins loaded\n")

    streamer = NFStreamer(
        source=npf,
        statistical_analysis=True,
        udps=get_netguard_plugins(),
        idle_timeout=10,
        active_timeout=duration,
    )
    n_flows, n_alerts = 0, 0
    t0 = time.time()
    for flow in streamer:
        n_flows += 1
        a = engine.classify(flow)
        if a is not None:
            n_alerts += 1
            _print_alert(a)
        if time.time() - t0 > duration + 5:
            break
        if n_flows >= 500:  # safety cap
            break

    print(f"\n  Captured {n_flows} flows, emitted {n_alerts} alerts.")
    print("=" * 76)
    return 0


def _replay_csv(engine: InferenceEngine, csv_path: str, max_rows: int) -> int:
    print("\n" + "=" * 76)
    print(f" CSV REPLAY {csv_path}".center(76))
    print("=" * 76)
    import pandas as pd
    df = pd.read_csv(csv_path, nrows=max_rows)
    df.columns = df.columns.str.strip()
    drop_cols = [c for c in df.columns if c not in engine.feature_names + ["Label"]]
    if drop_cols:
        df = df.drop(columns=drop_cols)
    # Ensure we have all feature columns; missing ones become NaN
    for c in engine.feature_names:
        if c not in df.columns:
            df[c] = np.nan

    n_alerts = 0
    for _, row in df.iterrows():
        feat = {c: float(row[c]) for c in engine.feature_names if not pd.isna(row[c])}
        a = engine.classify_feature_dict(feat)
        if a is not None:
            n_alerts += 1
            if n_alerts <= 25:
                _print_alert(a)

    print(f"\n  Processed {len(df)} rows, {n_alerts} alerts.")
    print("=" * 76)
    return 0


def main():
    parser = argparse.ArgumentParser(description="NetGuard inference smoke test")
    parser.add_argument("--interface", help="Live capture friendly name or NPF path")
    parser.add_argument("--duration", type=int, default=20,
                        help="Live capture seconds (default 20)")
    parser.add_argument("--pcap", help="Offline PCAP file path")
    parser.add_argument("--replay-csv", help="CICIDS-style CSV file to replay")
    parser.add_argument("--max-rows", type=int, default=2000,
                        help="Max rows to read from --replay-csv (default 2000)")
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR))
    parser.add_argument("--binary-threshold", type=float, default=None,
                        help="Override binary gate threshold (default: thresholds.json f1_optimal)")
    parser.add_argument("--anomaly-threshold", type=float, default=None,
                        help="Override anomaly distance threshold (default: p99)")
    parser.add_argument("--anomaly-mode", choices=["p95", "p99"], default="p99",
                        help="Anomaly threshold mode: p95 (5%%) or p99 (1%%, default)")
    parser.add_argument("--enable-anomaly-alerts", action="store_true",
                        help="Allow K-Means-only ANOMALY alerts to fire. Default OFF "
                             "because lab-benign manifold flags ~28%% of real home "
                             "traffic; the score stays in alert metadata regardless.")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%H:%M:%S",
    )

    engine = InferenceEngine(
        models_dir=Path(args.models_dir),
        binary_threshold=args.binary_threshold,
        anomaly_threshold=args.anomaly_threshold,
        anomaly_mode=args.anomaly_mode,
        anomaly_alerts_enabled=args.enable_anomaly_alerts,
    )

    rcs = []
    rcs.append(_smoke_mock(engine))

    if args.pcap:
        # PCAP is the same as live, just with a file source
        from app.capture._npcap_setup import ensure_npcap_dll_path
        ensure_npcap_dll_path()
        from nfstream import NFStreamer
        from app.capture.nfstream_plugins import get_netguard_plugins
        print(f"\n  PCAP replay: {args.pcap}")
        streamer = NFStreamer(
            source=args.pcap, statistical_analysis=True,
            udps=get_netguard_plugins(),
        )
        n, alerts = 0, 0
        for flow in streamer:
            n += 1
            a = engine.classify(flow)
            if a:
                alerts += 1
                if alerts <= 25:
                    _print_alert(a)
        print(f"  {n} flows, {alerts} alerts.\n")

    if args.interface:
        rcs.append(_live(engine, args.interface, args.duration))

    if args.replay_csv:
        rcs.append(_replay_csv(engine, args.replay_csv, args.max_rows))

    sys.exit(max(rcs) if rcs else 0)


if __name__ == "__main__":
    main()
