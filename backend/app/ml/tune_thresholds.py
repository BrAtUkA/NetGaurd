"""
NetGuard - Post-hoc threshold tuning and probability calibration for Track C.

Runs AFTER `train_production.py`. Uses the 3% stratified calibration slice
that Track C set aside (saved as `calibration_holdout.npz`) to:

    1. Find F1-optimal per-class thresholds (one-vs-rest sweep)
    2. Find F1-optimal threshold for the binary XGBoost gate, plus a
       high-precision operating point (>= 0.95 precision)
    3. Set K-Means anomaly thresholds at the 95th and 99th percentiles of
       benign-flow distance (i.e. 5% and 1% benign false-positive rates)
    4. Fit isotonic-regression calibrators per class and for the binary
       gate, so the dashboard can display meaningful confidence numbers

All three together implement Tier 1 improvements A + B + D from yesterday's
discussion. The hybrid decision rule (Tier 1 C) is a contract for the live
inference layer (to be written next when we build capture/inference); the
thresholds and calibrators saved here are its inputs.

Outputs to `backend/app/ml/models_c/`:
    thresholds.json         per-class thresholds, binary thresholds, KMeans thresholds
    calibrators.joblib      dict of isotonic regressors keyed by class name + 'binary'
    threshold_analysis.json full PR-curve data, for dashboard plotting later
"""

import json
import logging
import sys
import time
from pathlib import Path

# UTF-8 stdout
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import joblib
import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import precision_recall_fscore_support

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

MODELS_C_DIR = Path(__file__).parent / "models_c"

# Sweep grid for threshold search
THRESHOLD_GRID = np.arange(0.05, 0.96, 0.02)

# Anomaly threshold percentiles to compute on benign distances
ANOMALY_PERCENTILES = (95.0, 99.0)


# ---------------------------------------------------------------------------
# Load artifacts
# ---------------------------------------------------------------------------

def load_track_c():
    if not MODELS_C_DIR.exists() or not (MODELS_C_DIR / "xgboost.joblib").exists():
        raise FileNotFoundError(
            f"Track C artifacts missing in {MODELS_C_DIR}. "
            "Run `python backend/app/ml/train_production.py` first."
        )

    xgb_multi = joblib.load(MODELS_C_DIR / "xgboost.joblib")
    xgb_binary = joblib.load(MODELS_C_DIR / "xgboost_binary.joblib")
    kmeans = joblib.load(MODELS_C_DIR / "kmeans.joblib")
    class_names = json.loads((MODELS_C_DIR / "class_names.json").read_text())

    npz = np.load(MODELS_C_DIR / "calibration_holdout.npz")
    X_calib = npz["X"]
    y_multi = npz["y_multi"].astype(int)
    y_binary = npz["y_binary"].astype(int)

    logger.info(
        "Loaded Track C: %d-class XGB, binary XGB, KMeans (%d clusters), %d calibration rows",
        len(class_names), kmeans.n_clusters, len(X_calib),
    )
    return xgb_multi, xgb_binary, kmeans, class_names, X_calib, y_multi, y_binary


# ---------------------------------------------------------------------------
# Per-class threshold sweep (one-vs-rest)
# ---------------------------------------------------------------------------

def tune_per_class_thresholds(
    probs: np.ndarray, y_multi: np.ndarray, class_names: list,
) -> tuple[dict, dict]:
    """
    For each class c, treat it as a one-vs-rest binary problem on the calib
    slice probabilities, sweep threshold, and pick the F1-optimal point.

    Returns (best_thresholds, full_curves). full_curves saves the entire
    sweep so the dashboard can render precision/recall vs threshold plots.
    """
    best_thresholds: dict = {}
    full_curves: dict = {}

    for c_idx, cname in enumerate(class_names):
        y_oneVrest = (y_multi == c_idx).astype(int)
        probs_c = probs[:, c_idx]
        n_pos = int(y_oneVrest.sum())

        if n_pos == 0:
            logger.info("[%s] no positive samples in calib slice - skipping", cname)
            best_thresholds[cname] = {
                "threshold": 0.5, "precision": 0.0, "recall": 0.0, "f1": 0.0,
                "n_positive_in_calib": 0,
            }
            continue

        curve = []
        best_f1 = -1.0
        best = None
        for t in THRESHOLD_GRID:
            y_pred = (probs_c >= t).astype(int)
            prec, rec, f1, _ = precision_recall_fscore_support(
                y_oneVrest, y_pred, average="binary", zero_division=0,
            )
            curve.append({
                "threshold": float(round(t, 4)),
                "precision": round(float(prec), 6),
                "recall": round(float(rec), 6),
                "f1": round(float(f1), 6),
            })
            if f1 > best_f1:
                best_f1 = f1
                best = {
                    "threshold": float(round(t, 4)),
                    "precision": round(float(prec), 6),
                    "recall": round(float(rec), 6),
                    "f1": round(float(f1), 6),
                }

        best["n_positive_in_calib"] = n_pos
        logger.info(
            "[%s] best threshold=%.2f  prec=%.4f  rec=%.4f  f1=%.4f  (n=%d)",
            cname, best["threshold"], best["precision"], best["recall"],
            best["f1"], n_pos,
        )
        best_thresholds[cname] = best
        full_curves[cname] = curve

    return best_thresholds, full_curves


# ---------------------------------------------------------------------------
# Binary gate threshold sweep with high-precision operating point
# ---------------------------------------------------------------------------

def tune_binary_thresholds(probs_attack: np.ndarray, y_binary: np.ndarray) -> dict:
    curve = []
    best_f1 = -1.0
    best_f1_pt = None
    best_high_prec_pt = None  # highest recall with precision >= 0.95

    for t in THRESHOLD_GRID:
        y_pred = (probs_attack >= t).astype(int)
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_binary, y_pred, average="binary", zero_division=0,
        )
        pt = {
            "threshold": float(round(t, 4)),
            "precision": round(float(prec), 6),
            "recall": round(float(rec), 6),
            "f1": round(float(f1), 6),
        }
        curve.append(pt)
        if f1 > best_f1:
            best_f1 = f1
            best_f1_pt = pt
        if prec >= 0.95:
            if best_high_prec_pt is None or rec > best_high_prec_pt["recall"]:
                best_high_prec_pt = pt

    if best_high_prec_pt is None:
        # Fall back to the best F1 point if no >=0.95 precision threshold exists
        best_high_prec_pt = best_f1_pt

    logger.info(
        "[binary] F1-optimal: threshold=%.2f  prec=%.4f  rec=%.4f  f1=%.4f",
        best_f1_pt["threshold"], best_f1_pt["precision"],
        best_f1_pt["recall"], best_f1_pt["f1"],
    )
    logger.info(
        "[binary] High-precision (prec>=0.95): threshold=%.2f  prec=%.4f  rec=%.4f  f1=%.4f",
        best_high_prec_pt["threshold"], best_high_prec_pt["precision"],
        best_high_prec_pt["recall"], best_high_prec_pt["f1"],
    )
    return {
        "f1_optimal": best_f1_pt,
        "high_precision": best_high_prec_pt,
        "curve": curve,
    }


# ---------------------------------------------------------------------------
# K-Means anomaly threshold (distance percentiles on benign rows)
# ---------------------------------------------------------------------------

def tune_kmeans_threshold(
    kmeans, X_calib: np.ndarray, y_multi: np.ndarray, benign_idx: int,
) -> dict:
    benign_mask = y_multi == benign_idx
    X_benign = X_calib[benign_mask]
    if len(X_benign) == 0:
        logger.warning("No benign rows in calib slice; using attack distances as fallback")
        X_benign = X_calib

    # KMeans.transform gives distance to every centroid; min across columns
    # is distance to the nearest centroid - the anomaly score.
    benign_dists = kmeans.transform(X_benign).min(axis=1)

    thresholds = {}
    for p in ANOMALY_PERCENTILES:
        v = float(np.percentile(benign_dists, p))
        thresholds[f"p{int(p)}"] = round(v, 6)
        logger.info(
            "[kmeans] %.0fth-pct benign distance: %.4f  (means ~%.0f%% benign FP rate)",
            p, v, 100 - p,
        )

    # Also report attack distances for reference - so we can see how separable
    # benign and attack actually are at the chosen thresholds.
    attack_mask = ~benign_mask
    if attack_mask.any():
        attack_dists = kmeans.transform(X_calib[attack_mask]).min(axis=1)
        for p in ANOMALY_PERCENTILES:
            t = thresholds[f"p{int(p)}"]
            recall = float((attack_dists >= t).mean())
            logger.info(
                "[kmeans] at threshold p%d (=%.4f): attack recall=%.4f",
                int(p), t, recall,
            )

    thresholds["benign_distance_stats"] = {
        "mean": round(float(benign_dists.mean()), 6),
        "median": round(float(np.median(benign_dists)), 6),
        "std": round(float(benign_dists.std()), 6),
        "min": round(float(benign_dists.min()), 6),
        "max": round(float(benign_dists.max()), 6),
    }
    return thresholds


# ---------------------------------------------------------------------------
# Isotonic calibration per class (and binary)
# ---------------------------------------------------------------------------

def fit_calibrators(probs: np.ndarray, y_multi: np.ndarray, class_names: list) -> dict:
    """
    Fit one isotonic regressor per class against its one-vs-rest binary
    target. The dashboard applies the right regressor to translate raw
    XGBoost probabilities into well-calibrated confidence values.
    """
    calibrators: dict = {}
    for c_idx, cname in enumerate(class_names):
        y_oneVrest = (y_multi == c_idx).astype(int)
        if y_oneVrest.sum() < 10:
            logger.info("[%s] too few positives (%d) for calibration - using identity",
                        cname, int(y_oneVrest.sum()))
            calibrators[cname] = None
            continue
        ir = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
        ir.fit(probs[:, c_idx], y_oneVrest)
        calibrators[cname] = ir
    return calibrators


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    overall_start = time.time()
    logger.info("=" * 64)
    logger.info("NetGuard - Track C threshold tuning + calibration")
    logger.info("=" * 64)

    xgb_multi, xgb_binary, kmeans, class_names, X_calib, y_multi, y_binary = load_track_c()
    benign_idx = class_names.index("BENIGN")

    # 1. Predict probabilities on the calibration slice
    logger.info("--- Phase 1/4: Predict probs on calib slice ---")
    t0 = time.time()
    probs_multi = xgb_multi.predict_proba(X_calib)
    probs_binary = xgb_binary.predict_proba(X_calib)[:, 1]  # P(attack)
    logger.info("Predicted multi-class + binary probs in %.2fs", time.time() - t0)

    # 2. Per-class threshold sweep
    logger.info("--- Phase 2/4: Per-class threshold tuning ---")
    per_class_thresholds, per_class_curves = tune_per_class_thresholds(
        probs_multi, y_multi, class_names,
    )

    # 3. Binary gate threshold tuning
    logger.info("--- Phase 3/4: Binary gate threshold tuning ---")
    binary_thresholds = tune_binary_thresholds(probs_binary, y_binary)

    # 4. K-Means anomaly threshold
    logger.info("--- Phase 4/4: K-Means anomaly threshold ---")
    kmeans_thresholds = tune_kmeans_threshold(kmeans, X_calib, y_multi, benign_idx)

    # 5. Calibrators
    logger.info("--- Fit isotonic calibrators ---")
    calibrators_multi = fit_calibrators(probs_multi, y_multi, class_names)
    # Binary calibrator: a single regressor on probs_binary -> y_binary
    if y_binary.sum() >= 10:
        ir_bin = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
        ir_bin.fit(probs_binary, y_binary)
        calibrators_multi["__binary__"] = ir_bin
    else:
        calibrators_multi["__binary__"] = None

    # Save
    thresholds_out = {
        "per_class": per_class_thresholds,
        "binary": binary_thresholds,
        "kmeans_anomaly": kmeans_thresholds,
        "anomaly_threshold_recommendation": kmeans_thresholds["p95"],
        "method_notes": {
            "per_class": "F1-optimal threshold on one-vs-rest probabilities (calib slice)",
            "binary": "f1_optimal: max F1 on calib slice. high_precision: max recall with precision >= 0.95",
            "kmeans": "p95 = 95th percentile of benign distance (5% benign FP rate). p99 = 1% benign FP rate.",
        },
    }
    (MODELS_C_DIR / "thresholds.json").write_text(json.dumps(thresholds_out, indent=2))

    analysis = {
        "calib_slice_size": int(len(X_calib)),
        "per_class_curves": per_class_curves,
        "binary_curve": binary_thresholds["curve"],
    }
    (MODELS_C_DIR / "threshold_analysis.json").write_text(json.dumps(analysis, indent=2))

    joblib.dump(calibrators_multi, MODELS_C_DIR / "calibrators.joblib", compress=3)

    elapsed = time.time() - overall_start
    logger.info("")
    logger.info("=" * 76)
    logger.info("THRESHOLD TUNING COMPLETE  (%.1f sec)", elapsed)
    logger.info("=" * 76)
    logger.info("Per-class F1-optimal thresholds:")
    for cname, info in per_class_thresholds.items():
        logger.info(
            "  %-15s  thr=%.2f  prec=%.4f  rec=%.4f  f1=%.4f",
            cname, info["threshold"], info["precision"],
            info["recall"], info["f1"],
        )
    logger.info("")
    logger.info("Binary gate:")
    logger.info("  F1-optimal:    thr=%.2f  prec=%.4f  rec=%.4f  f1=%.4f",
                binary_thresholds["f1_optimal"]["threshold"],
                binary_thresholds["f1_optimal"]["precision"],
                binary_thresholds["f1_optimal"]["recall"],
                binary_thresholds["f1_optimal"]["f1"])
    logger.info("  High-prec:     thr=%.2f  prec=%.4f  rec=%.4f  f1=%.4f",
                binary_thresholds["high_precision"]["threshold"],
                binary_thresholds["high_precision"]["precision"],
                binary_thresholds["high_precision"]["recall"],
                binary_thresholds["high_precision"]["f1"])
    logger.info("")
    logger.info("K-Means anomaly:")
    for k, v in kmeans_thresholds.items():
        if k.startswith("p"):
            logger.info("  %s = %.4f", k, v)
    logger.info("=" * 76)
    logger.info("Saved: thresholds.json, threshold_analysis.json, calibrators.joblib")


if __name__ == "__main__":
    main()
