"""
NetGuard — cross-year evaluation on CIC-IDS2018.

Loads the 2017-trained artifacts (imputer, scaler, models, class_names,
feature_names, constant_cols) and evaluates them on the 2018 dataset. This
quantifies how well the detector **generalises** to attacks captured a year
later in a different lab environment — the single highest-leverage piece of
evidence for the ML viva that the system isn't just memorising 2017's
patterns.

Why this matters academically:
    Train-test split metrics on a single dataset measure interpolation. A
    rigorous IDS evaluation requires testing on a DIFFERENT dataset captured
    later, which measures **distribution-shift robustness** — the property
    that actually predicts whether the model is useful in production.

Output:
    backend/app/ml/models/metrics_cicids2018.json
"""

import json
import logging
import sys
import time
from pathlib import Path

# Force UTF-8 stdout — see train.py for rationale.
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))
from app.ml.preprocess import (  # noqa: E402
    prepare_cicids2018_for_eval,
    prepare_holdout_2018,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

DATA_DIR_2018 = _BACKEND_DIR / "data" / "cicids2018"

# Sample size per CSV file. The 2018 dataset is ~6.7 GB — full load is
# unnecessary for evaluation. 100K rows × 10 files = 1M rows, plenty for
# stable cross-year metrics. Set to None to load everything.
SAMPLE_PER_FILE = 100_000

# CLI flags:
#   --track b   evaluate Track B models from models_b/ (default: Track A)
#   --holdout   evaluate only against 2018 days the model never saw
#               (Track B's held-out days). Lets Track A and Track B be
#               compared apples-to-apples on the same data.
TRACK = "b" if "b" in sys.argv and "--track" in sys.argv else "a"
USE_HOLDOUT_DAYS = "--holdout" in sys.argv
MODELS_DIR = (
    Path(__file__).parent / ("models_b" if TRACK == "b" else "models")
)


def load_artifacts() -> dict:
    """Load every artifact written by train.py."""
    if not MODELS_DIR.exists() or not (MODELS_DIR / "feature_names.json").exists():
        raise FileNotFoundError(
            f"Trained artifacts missing in {MODELS_DIR}. "
            "Run `python backend/app/ml/train.py` first."
        )

    feature_names = json.loads((MODELS_DIR / "feature_names.json").read_text())
    class_names = json.loads((MODELS_DIR / "class_names.json").read_text())
    constant_cols = json.loads((MODELS_DIR / "constant_cols.json").read_text())

    imputer = joblib.load(MODELS_DIR / "imputer.joblib")
    scaler = joblib.load(MODELS_DIR / "scaler.joblib")

    multiclass_models, binary_models = {}, {}
    for joblib_file in sorted(MODELS_DIR.glob("*.joblib")):
        name = joblib_file.stem
        if name in ("imputer", "scaler", "kmeans"):
            continue
        if name.endswith("_binary"):
            binary_models[name] = joblib.load(joblib_file)
        else:
            multiclass_models[name] = joblib.load(joblib_file)

    logger.info(
        "Loaded artifacts: %d multi-class, %d binary, scaler+imputer",
        len(multiclass_models), len(binary_models),
    )
    return {
        "feature_names": feature_names,
        "class_names": class_names,
        "constant_cols": constant_cols,
        "imputer": imputer,
        "scaler": scaler,
        "multiclass_models": multiclass_models,
        "binary_models": binary_models,
    }


def evaluate_multiclass(
    multiclass_models: dict,
    X: np.ndarray,
    y_multi: np.ndarray,
    class_names: list,
    present_classes: list,
) -> dict:
    """Predict with each multi-class model on 2018, collect metrics."""
    results: dict = {}
    benign_idx = class_names.index("BENIGN")

    for name, model in multiclass_models.items():
        logger.info("[%s] Predicting on 2018 ...", name)
        t0 = time.time()
        y_pred = model.predict(X)
        infer_secs = time.time() - t0

        acc = accuracy_score(y_multi, y_pred)
        f1_macro = f1_score(y_multi, y_pred, average="macro", zero_division=0)
        f1_weighted = f1_score(y_multi, y_pred, average="weighted", zero_division=0)

        # Binary collapse on 2018
        y_bin_true = (y_multi != benign_idx).astype(int)
        y_bin_pred = (y_pred != benign_idx).astype(int)
        f1_binary = f1_score(y_bin_true, y_bin_pred, zero_division=0)

        # Restrict per-class report to classes actually present in 2018 —
        # otherwise zeros for absent classes (e.g. PortScan) bias macro F1.
        report = classification_report(
            y_multi, y_pred,
            labels=[class_names.index(c) for c in present_classes],
            target_names=present_classes,
            output_dict=True,
            zero_division=0,
        )

        cm = confusion_matrix(
            y_multi, y_pred,
            labels=list(range(len(class_names))),
        )

        logger.info(
            "[%s] 2018  acc=%.4f  f1_macro=%.4f  f1_binary=%.4f  (infer %.1fs)",
            name, acc, f1_macro, f1_binary, infer_secs,
        )
        results[name] = {
            "accuracy": round(acc, 6),
            "f1_macro_present_only": round(
                f1_score(y_multi, y_pred, labels=[class_names.index(c) for c in present_classes],
                         average="macro", zero_division=0), 6,
            ),
            "f1_macro": round(f1_macro, 6),
            "f1_weighted": round(f1_weighted, 6),
            "f1_binary_collapsed": round(f1_binary, 6),
            "inference_seconds": round(infer_secs, 2),
            "per_class": {
                cls: {k: round(v, 6) for k, v in report[cls].items()}
                for cls in present_classes if cls in report
            },
            "confusion_matrix": cm.tolist(),
            "confusion_matrix_labels": class_names,
        }
    return results


def evaluate_binary(
    binary_models: dict,
    X: np.ndarray,
    y_binary: np.ndarray,
) -> dict:
    """Evaluate the dedicated binary gate models on 2018."""
    results: dict = {}
    for name, model in binary_models.items():
        logger.info("[%s] Predicting on 2018 ...", name)
        t0 = time.time()
        y_pred = model.predict(X)
        infer_secs = time.time() - t0

        acc = accuracy_score(y_binary, y_pred)
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_binary, y_pred, average="binary", zero_division=0,
        )
        logger.info(
            "[%s] 2018  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f  (infer %.1fs)",
            name, acc, prec, rec, f1, infer_secs,
        )
        results[name] = {
            "accuracy": round(acc, 6),
            "precision": round(prec, 6),
            "recall": round(rec, 6),
            "f1": round(f1, 6),
            "inference_seconds": round(infer_secs, 2),
        }
    return results


def main():
    overall_start = time.time()
    logger.info("=" * 64)
    mode = ("Track B" if TRACK == "b" else "Track A")
    holdout = " — held-out 2018 days only" if USE_HOLDOUT_DAYS else " — full 2018 sample"
    logger.info("NetGuard — Cross-year Evaluation (%s%s)", mode, holdout)
    logger.info("Models from: %s", MODELS_DIR.name)
    logger.info("=" * 64)

    artifacts = load_artifacts()

    # 1. Load 2018 — either the full sample or only the held-out days
    logger.info("--- Phase 1/4: Load and align CIC-IDS2018 ---")
    if USE_HOLDOUT_DAYS:
        X, y_binary, y_multi, present_classes = prepare_holdout_2018(
            DATA_DIR_2018,
            feature_names=artifacts["feature_names"],
            class_names=artifacts["class_names"],
            constant_cols=artifacts["constant_cols"],
            sample_per_file=SAMPLE_PER_FILE,
        )
    else:
        X, y_binary, y_multi, present_classes = prepare_cicids2018_for_eval(
            DATA_DIR_2018,
            feature_names_2017=artifacts["feature_names"],
            class_names_2017=artifacts["class_names"],
            constant_cols_2017=artifacts["constant_cols"],
            sample_per_file=SAMPLE_PER_FILE,
        )

    # 2. Apply the 2017-trained imputer + scaler
    logger.info("--- Phase 2/4: Apply 2017 imputer + scaler ---")
    X = artifacts["imputer"].transform(X)
    X = artifacts["scaler"].transform(X)
    logger.info("Aligned matrix: %d samples × %d features", X.shape[0], X.shape[1])

    # 3. Multi-class evaluation
    logger.info("--- Phase 3/4: Multi-class evaluation on 2018 ---")
    multiclass_results = evaluate_multiclass(
        artifacts["multiclass_models"],
        X, y_multi,
        artifacts["class_names"],
        present_classes,
    )

    # 4. Binary gate evaluation
    logger.info("--- Phase 4/4: Binary gate evaluation on 2018 ---")
    binary_results = evaluate_binary(artifacts["binary_models"], X, y_binary)

    # Save — filename encodes which 2018 slice was used so output files
    # don't clobber each other when running multiple modes.
    suffix = "_holdout" if USE_HOLDOUT_DAYS else ""
    output = {
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "track": TRACK,
        "dataset": "CIC-IDS2018",
        "slice": ("holdout_days_only" if USE_HOLDOUT_DAYS else "full_2018_sample"),
        "sample_per_file": SAMPLE_PER_FILE,
        "n_eval_samples": int(X.shape[0]),
        "present_classes": present_classes,
        "multiclass": multiclass_results,
        "binary": binary_results,
    }
    out_path = MODELS_DIR / f"metrics_cicids2018{suffix}.json"
    out_path.write_text(json.dumps(output, indent=2))
    logger.info("Saved → %s", out_path)

    # Summary table
    logger.info("")
    logger.info("=" * 76)
    logger.info("CROSS-YEAR EVALUATION COMPLETE  (%.1f min)", (time.time() - overall_start) / 60)
    logger.info("=" * 76)
    logger.info("Multi-class on 2018:")
    logger.info("  %-22s  %8s  %12s  %10s", "Model", "Accuracy", "F1 (present)", "F1 binary*")
    for name, r in multiclass_results.items():
        logger.info(
            "  %-22s  %8.4f  %12.4f  %10.4f",
            name, r["accuracy"], r["f1_macro_present_only"], r["f1_binary_collapsed"],
        )
    logger.info("")
    logger.info("Binary gate on 2018:")
    for name, r in binary_results.items():
        logger.info(
            "  %-22s  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f",
            name, r["accuracy"], r["precision"], r["recall"], r["f1"],
        )
    logger.info("=" * 76)


if __name__ == "__main__":
    main()
