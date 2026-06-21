"""
NetGuard — ML training pipeline.

Run once to train every model and save artifacts to ``backend/app/ml/models/``.

    cd F:/NetGaurd
    python backend/app/ml/train.py

Pipeline (in execution order):

    1. Load + structural-clean CICIDS2017 (NaN preserved)
    2. Encode labels, build float32 feature matrix
    3. Stratified 80/20 train/test split
    4. Fit SimpleImputer (median) on TRAIN only, transform both halves
    5. Fit StandardScaler on the (still unbalanced) imputed X_train
    6. Train K-Means on FULL benign training data (before undersampling)
    7. Balance the training set with RandomUnderSampler + SMOTE
    8. Train 6 multi-class models, evaluate on the held-out test set
    9. Train binary RF + binary XGBoost (the operational gate models)
   10. 5-fold stratified CV on RF + XGBoost (multi-class) for confidence
   11. Save every artifact + reproducible split indices

Hybrid binary/multi-class strategy:
    * All 6 algorithms train multi-class (the comparative ML story).
    * Binary metrics for those 6 are derived by collapsing the multi-class
      prediction (``y_pred != benign_idx``).
    * Additionally, RF and XGBoost are trained as DEDICATED binary
      classifiers. The live dashboard runs the binary gate first; a positive
      detection then triggers the multi-class category prediction. This
      mirrors how production IDS pipelines stage cheap-then-expensive
      classification.

Outputs to ``backend/app/ml/models/``:

    <model>.joblib              6 supervised multi-class models
    <model>_binary.joblib       Binary RF, binary XGBoost
    kmeans.joblib               Anomaly-distance model
    imputer.joblib              SimpleImputer fitted on train (medians)
    scaler.joblib               StandardScaler fitted on imputed train
    feature_names.json          70 feature names, ordered — INFERENCE CONTRACT
    class_names.json            class index → label string
    constant_cols.json          columns the 2017 pipeline dropped (for 2018 eval)
    metrics.json                multi-class evaluation on 2017 test set
    metrics_binary.json         binary RF / XGBoost evaluation
    cv_metrics.json             5-fold CV mean/std for RF + XGBoost
    split_indices.npz           train/test row indices for reproducibility
    training_metadata.json      provenance, balancing parameters, runtime
"""

import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Force UTF-8 on stdout/stderr so log lines containing non-ASCII characters
# (arrows, em-dashes, etc.) don't trigger UnicodeEncodeError on Windows
# cp1252 console — the logging module silently swallows those errors and
# drops entire log lines, which would hide save-confirmation messages.
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import joblib
import numpy as np
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from sklearn.calibration import CalibratedClassifierCV
from sklearn.cluster import MiniBatchKMeans
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
import xgboost as xgb

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))
from app.ml.preprocess import (  # noqa: E402
    encode_labels,
    get_feature_matrix,
    load_cicids2017_raw,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

MODELS_DIR = Path(__file__).parent / "models"
DATA_DIR = _BACKEND_DIR / "data" / "cicids2017"
RANDOM_STATE = 42

# Class balancing targets — chosen to keep total training under ~400K rows
# while preserving every class. These bounds reflect the trade-off between
# minority-class detection and runtime; adjust if SVM/KNN training is too slow.
BENIGN_CAP = 200_000        # cap BENIGN class (originally ~1.7M in train split)
ATTACK_CAP = 30_000         # cap any large attack class (DoS, DDoS, PortScan)
SMOTE_FLOOR = 5_000         # SMOTE minorities up to this count
INFILTRATION_TARGET = 1_000  # Infiltration has only ~29 samples — special-cased

# Cross-validation: only run on the operational models. Running CV on KNN/SVM
# at this dataset scale would take an hour+ for negligible academic gain.
CV_FOLDS = 5
CV_MODELS = ("random_forest", "xgboost")

# Per-model training subsample sizes. liblinear (LinearSVC) is single-threaded
# C-code and scales superlinearly in n_samples; on the full 308K balanced set
# wrapped in a 3-fold CalibratedClassifierCV (= 3 folds * 8 one-vs-rest = 24
# sequential fits) it can take many hours. KNN's *inference* cost is O(n_train)
# per query, so subsampling train also speeds up evaluation. These caps are
# academic-comparison tier — they don't affect the operational models (RF,
# XGBoost) which still see the full balanced set.
TRAINING_SUBSAMPLES = {
    "svm": 100_000,
    "knn": 50_000,
}


# ---------------------------------------------------------------------------
# Step 1: Train / Test split (with index tracking)
# ---------------------------------------------------------------------------

def split_data(X: np.ndarray, y: np.ndarray):
    """Stratified 80/20 split. Returns indices too, for reproducibility."""
    indices = np.arange(len(X), dtype=np.int64)
    train_idx, test_idx = train_test_split(
        indices,
        test_size=0.20,
        random_state=RANDOM_STATE,
        stratify=y,
    )
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]
    logger.info("Split → Train: %d  |  Test: %d", len(X_train), len(X_test))
    return X_train, X_test, y_train, y_test, train_idx, test_idx


# ---------------------------------------------------------------------------
# Step 2: NaN imputation — train-only fit, no leakage
# ---------------------------------------------------------------------------

def fit_imputer(X_train: np.ndarray) -> tuple[SimpleImputer, np.ndarray]:
    """
    Fit a median imputer on the training set ONLY. The fitted imputer is
    saved to disk and re-applied at inference time for live capture.

    Returns the fitted imputer and the imputed X_train.
    """
    imputer = SimpleImputer(strategy="median", copy=False)
    X_train_imputed = imputer.fit_transform(X_train)
    nan_count = np.isnan(X_train).sum()
    logger.info("Imputer fitted; %d NaN values filled in train set", nan_count)
    return imputer, X_train_imputed


# ---------------------------------------------------------------------------
# Step 3: Class balancing (training set only — test set is NEVER touched)
# ---------------------------------------------------------------------------

def balance_training_set(
    X_train: np.ndarray,
    y_train: np.ndarray,
    class_names: list,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Two-phase balancing:

    Phase 1 — RandomUnderSampler
        BENIGN: ~1.7M → BENIGN_CAP (200K)
        Large attack classes (DoS, DDoS, PortScan): → ATTACK_CAP (30K each)
        Tiny classes (Bot, WebAttack, BruteForce, Infiltration) untouched.

    Phase 2 — SMOTE
        Minorities below SMOTE_FLOOR are synthetically oversampled.
        Infiltration (only ~29 train samples) gets a lower dedicated target
        because heavy SMOTE from a tiny base produces visibly synthetic noise.

    Test set is untouched — keeps real-world distribution for honest metrics.
    """
    n_classes = len(class_names)
    benign_idx = class_names.index("BENIGN")
    counts = np.bincount(y_train.astype(int), minlength=n_classes)

    logger.info("Class distribution before balancing:")
    for i, c in enumerate(class_names):
        logger.info("  [%d] %-15s  %d", i, c, counts[i])

    # ----- Phase 1: undersample -----
    under_targets = {}
    for idx, count in enumerate(counts):
        if count == 0:
            continue
        if idx == benign_idx and count > BENIGN_CAP:
            under_targets[idx] = BENIGN_CAP
        elif idx != benign_idx and count > ATTACK_CAP:
            under_targets[idx] = ATTACK_CAP

    if under_targets:
        under = RandomUnderSampler(sampling_strategy=under_targets, random_state=RANDOM_STATE)
        X_u, y_u = under.fit_resample(X_train, y_train)
        logger.info("After undersampling: %d samples (was %d)", len(X_u), len(X_train))
    else:
        X_u, y_u = X_train, y_train

    # ----- Phase 2: SMOTE -----
    under_counts = np.bincount(y_u.astype(int), minlength=n_classes)
    majority_count = int(under_counts.max())

    smote_targets = {}
    for idx, count in enumerate(under_counts):
        if count == 0 or idx == benign_idx:
            continue
        if count < SMOTE_FLOOR:
            target = INFILTRATION_TARGET if count < 100 else SMOTE_FLOOR
            smote_targets[idx] = min(target, majority_count)

    if smote_targets:
        min_minority = min(under_counts[idx] for idx in smote_targets if under_counts[idx] > 0)
        k = min(5, int(min_minority) - 1)
        if k < 1:
            logger.warning(
                "Skipping SMOTE: smallest minority has only %d sample(s)", min_minority,
            )
            X_bal, y_bal = X_u, y_u
        else:
            logger.info("SMOTE targets (k=%d): %s", k, smote_targets)
            smote = SMOTE(
                sampling_strategy=smote_targets,
                k_neighbors=k,
                random_state=RANDOM_STATE,
            )
            X_bal, y_bal = smote.fit_resample(X_u, y_u)
            logger.info("After SMOTE: %d samples", len(X_bal))
    else:
        X_bal, y_bal = X_u, y_u

    final = np.bincount(y_bal.astype(int), minlength=n_classes)
    logger.info("Class distribution after balancing:")
    for i, c in enumerate(class_names):
        logger.info("  [%d] %-15s  %d", i, c, final[i])

    return X_bal, y_bal


# ---------------------------------------------------------------------------
# Step 4: Model definitions
# ---------------------------------------------------------------------------

def build_supervised_models(n_classes: int) -> dict:
    """
    Multi-class models. Notes on choices:

    * ``LinearSVC`` is used instead of an RBF SVM — RBF on 380K × 70 features
      takes days. LinearSVC + Platt scaling via CalibratedClassifierCV gives
      us a probability-yielding linear-margin classifier in minutes. This
      is a documented divergence from the v1 proposal.
    * ``DecisionTreeClassifier`` appears twice: a deep tree for performance
      and a shallow companion tree (max_depth=6) for the interpretability /
      feature-importance deliverable.
    * ``KNeighborsClassifier`` is included for academic completeness despite
      being inappropriate for real-time inference at this dataset scale.
    * ``XGBClassifier`` runs on CUDA via tree_method='hist'.
    """
    return {
        "logistic_regression": LogisticRegression(
            max_iter=2000,
            solver="lbfgs",
            C=1.0,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "decision_tree": DecisionTreeClassifier(
            max_depth=20,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "decision_tree_shallow": DecisionTreeClassifier(
            max_depth=6,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=100,
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "knn": KNeighborsClassifier(
            n_neighbors=5,
            n_jobs=-1,
            algorithm="ball_tree",  # better than brute force for 70-dim features
        ),
        "svm": CalibratedClassifierCV(
            LinearSVC(max_iter=10_000, class_weight="balanced", random_state=RANDOM_STATE, dual="auto"),
            cv=3,
            n_jobs=3,  # parallelize the 3 CV folds; LinearSVC itself is single-threaded
        ),
        "xgboost": xgb.XGBClassifier(
            n_estimators=300,
            max_depth=8,
            learning_rate=0.1,
            objective="multi:softprob",
            num_class=n_classes,
            device="cuda",
            tree_method="hist",
            eval_metric="mlogloss",
            early_stopping_rounds=20,
            random_state=RANDOM_STATE,
            verbosity=0,
        ),
    }


def build_binary_models() -> dict:
    """
    Dedicated binary classifiers — only the operational models that the live
    dashboard would actually use as the front gate (RF + XGBoost). The other
    four algorithms have their binary scores derived by collapsing the
    multi-class output, which is enough for academic comparison.
    """
    return {
        "random_forest_binary": RandomForestClassifier(
            n_estimators=100,
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "xgboost_binary": xgb.XGBClassifier(
            n_estimators=300,
            max_depth=8,
            learning_rate=0.1,
            objective="binary:logistic",
            device="cuda",
            tree_method="hist",
            eval_metric="logloss",
            early_stopping_rounds=20,
            random_state=RANDOM_STATE,
            verbosity=0,
        ),
    }


# ---------------------------------------------------------------------------
# Step 5: Training and evaluation
# ---------------------------------------------------------------------------

def _fit_with_optional_eval(model, X_train, y_train, X_test, y_test):
    """XGBoost wants an eval_set for early stopping; sklearn models don't."""
    if isinstance(model, xgb.XGBClassifier):
        model.fit(
            X_train, y_train,
            eval_set=[(X_test, y_test)],
            verbose=False,
        )
    else:
        model.fit(X_train, y_train)
    return model


def _stratified_subsample(
    X: np.ndarray, y: np.ndarray, target_size: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Stratified random subsample preserving class ratios."""
    if len(X) <= target_size:
        return X, y
    keep_idx, _ = train_test_split(
        np.arange(len(X)),
        train_size=target_size,
        random_state=RANDOM_STATE,
        stratify=y,
    )
    return X[keep_idx], y[keep_idx]


def train_multiclass_models(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    class_names: list,
) -> tuple[dict, dict]:
    models = build_supervised_models(len(class_names))
    trained: dict = {}
    metrics: dict = {}
    benign_idx = class_names.index("BENIGN")

    for name, model in models.items():
        # Per-model subsampling for liblinear-SVM and KNN — see comment on
        # TRAINING_SUBSAMPLES for rationale. Operational models (RF, XGBoost)
        # always see the full balanced set.
        if name in TRAINING_SUBSAMPLES:
            X_fit, y_fit = _stratified_subsample(
                X_train, y_train, TRAINING_SUBSAMPLES[name],
            )
            logger.info(
                "[%s] Subsampled training to %d (from %d) for runtime",
                name, len(X_fit), len(X_train),
            )
        else:
            X_fit, y_fit = X_train, y_train

        logger.info("[%s] Training ...", name)
        t0 = time.time()
        model = _fit_with_optional_eval(model, X_fit, y_fit, X_test, y_test)
        train_secs = time.time() - t0

        t1 = time.time()
        y_pred = model.predict(X_test)
        infer_secs = time.time() - t1
        # Per-flow inference latency in ms (dashboard cares about this)
        per_flow_ms = (infer_secs / max(len(X_test), 1)) * 1000

        acc = accuracy_score(y_test, y_pred)
        f1_macro = f1_score(y_test, y_pred, average="macro", zero_division=0)
        f1_weighted = f1_score(y_test, y_pred, average="weighted", zero_division=0)

        # Binary score derived from multi-class output (attack-vs-benign collapse)
        y_bin_test = (y_test != benign_idx).astype(int)
        y_bin_pred = (y_pred != benign_idx).astype(int)
        f1_binary = f1_score(y_bin_test, y_bin_pred, zero_division=0)

        report = classification_report(
            y_test, y_pred,
            target_names=class_names,
            output_dict=True,
            zero_division=0,
        )

        logger.info(
            "[%s] acc=%.4f  f1_macro=%.4f  f1_binary=%.4f  fit=%.1fs  infer=%.2fms/flow",
            name, acc, f1_macro, f1_binary, train_secs, per_flow_ms,
        )

        metrics[name] = {
            "accuracy": round(acc, 6),
            "f1_macro": round(f1_macro, 6),
            "f1_weighted": round(f1_weighted, 6),
            "f1_binary_collapsed": round(f1_binary, 6),
            "training_seconds": round(train_secs, 2),
            "inference_ms_per_flow": round(per_flow_ms, 4),
            "per_class": {
                cls: {k: round(v, 6) for k, v in report[cls].items()}
                for cls in class_names if cls in report
            },
        }
        trained[name] = model

    return trained, metrics


def train_binary_models(
    X_train: np.ndarray,
    y_train_binary: np.ndarray,
    X_test: np.ndarray,
    y_test_binary: np.ndarray,
) -> tuple[dict, dict]:
    """Train the dedicated binary RF + XGBoost gate models."""
    models = build_binary_models()
    trained: dict = {}
    metrics: dict = {}

    for name, model in models.items():
        logger.info("[%s] Training (binary) ...", name)
        t0 = time.time()
        model = _fit_with_optional_eval(model, X_train, y_train_binary, X_test, y_test_binary)
        train_secs = time.time() - t0

        y_pred = model.predict(X_test)
        acc = accuracy_score(y_test_binary, y_pred)
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_test_binary, y_pred, average="binary", zero_division=0,
        )

        logger.info(
            "[%s] acc=%.4f  precision=%.4f  recall=%.4f  f1=%.4f  fit=%.1fs",
            name, acc, prec, rec, f1, train_secs,
        )

        metrics[name] = {
            "accuracy": round(acc, 6),
            "precision": round(prec, 6),
            "recall": round(rec, 6),
            "f1": round(f1, 6),
            "training_seconds": round(train_secs, 2),
        }
        trained[name] = model

    return trained, metrics


def cross_validate_top_models(
    X_train: np.ndarray,
    y_train: np.ndarray,
    n_classes: int,
) -> dict:
    """
    5-fold stratified CV on the operational models only (RF + XGBoost).
    Provides a confidence interval / variance estimate that single-split
    metrics can't. Skipped for the four baseline algorithms because their
    runtime makes 5-fold prohibitive (KNN, SVM) or the additional info isn't
    interesting for the deliverable (LR, DT).
    """
    cv_metrics: dict = {}
    skf = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=RANDOM_STATE)

    candidates = {
        "random_forest": RandomForestClassifier(
            n_estimators=100, class_weight="balanced",
            n_jobs=-1, random_state=RANDOM_STATE,
        ),
        "xgboost": xgb.XGBClassifier(
            n_estimators=300, max_depth=8, learning_rate=0.1,
            objective="multi:softprob", num_class=n_classes,
            device="cuda", tree_method="hist", eval_metric="mlogloss",
            random_state=RANDOM_STATE, verbosity=0,
        ),
    }

    for name, base_model in candidates.items():
        logger.info("[CV] Running %d-fold for %s ...", CV_FOLDS, name)
        fold_acc, fold_f1m, fold_f1w = [], [], []
        for fi, (tr_idx, va_idx) in enumerate(skf.split(X_train, y_train)):
            t0 = time.time()
            # Fresh clone-like instance per fold to avoid state carry-over
            model = (
                base_model.__class__(**base_model.get_params())
                if not isinstance(base_model, xgb.XGBClassifier)
                else xgb.XGBClassifier(**base_model.get_params())
            )
            model.fit(X_train[tr_idx], y_train[tr_idx])
            y_pred = model.predict(X_train[va_idx])
            fa = accuracy_score(y_train[va_idx], y_pred)
            fm = f1_score(y_train[va_idx], y_pred, average="macro", zero_division=0)
            fw = f1_score(y_train[va_idx], y_pred, average="weighted", zero_division=0)
            fold_acc.append(fa)
            fold_f1m.append(fm)
            fold_f1w.append(fw)
            logger.info(
                "  fold %d/%d  acc=%.4f  f1_macro=%.4f  (%.1fs)",
                fi + 1, CV_FOLDS, fa, fm, time.time() - t0,
            )

        cv_metrics[name] = {
            "folds": CV_FOLDS,
            "accuracy_mean": round(float(np.mean(fold_acc)), 6),
            "accuracy_std": round(float(np.std(fold_acc)), 6),
            "f1_macro_mean": round(float(np.mean(fold_f1m)), 6),
            "f1_macro_std": round(float(np.std(fold_f1m)), 6),
            "f1_weighted_mean": round(float(np.mean(fold_f1w)), 6),
            "f1_weighted_std": round(float(np.std(fold_f1w)), 6),
            "per_fold_accuracy": [round(float(x), 6) for x in fold_acc],
            "per_fold_f1_macro": [round(float(x), 6) for x in fold_f1m],
        }

    return cv_metrics


# ---------------------------------------------------------------------------
# Step 6: K-Means anomaly model — trained on FULL benign train (no balancing)
# ---------------------------------------------------------------------------

def train_kmeans_full_benign(
    X_train_scaled_full: np.ndarray,
    y_train_full: np.ndarray,
    benign_idx: int,
    n_clusters: int,
) -> MiniBatchKMeans:
    """
    Train K-Means on every benign sample in the (unbalanced) training split.

    This is the change from the original implementation, which trained
    K-Means on the *undersampled* benign class (only 200K rows). Using the
    full benign training set gives the centroid manifold a more authentic
    representation of normal traffic — which is the entire point of using
    K-Means as an anomaly-detection complement to the supervised classifiers.

    MiniBatchKMeans rather than KMeans because the full benign train set is
    ~1.7M rows; full-batch K-Means with k=8 takes 30+ minutes and has no
    quality advantage at this scale.
    """
    benign_mask = y_train_full == benign_idx
    X_benign = X_train_scaled_full[benign_mask]
    logger.info(
        "[kmeans] Training on %d benign samples (full train), n_clusters=%d ...",
        len(X_benign), n_clusters,
    )
    t0 = time.time()
    km = MiniBatchKMeans(
        n_clusters=n_clusters,
        random_state=RANDOM_STATE,
        n_init=10,
        batch_size=10_000,
        max_iter=300,
    )
    km.fit(X_benign)
    logger.info("[kmeans] Done in %.1fs", time.time() - t0)
    return km


# ---------------------------------------------------------------------------
# Step 7: Save all artifacts
# ---------------------------------------------------------------------------

def save_artifacts(
    multiclass_models: dict,
    binary_models: dict,
    kmeans: MiniBatchKMeans,
    imputer: SimpleImputer,
    scaler: StandardScaler,
    feature_names: list,
    class_names: list,
    constant_cols: list,
    metrics: dict,
    metrics_binary: dict,
    cv_metrics: dict,
    train_idx: np.ndarray,
    test_idx: np.ndarray,
    dataset_info: dict,
    runtime_seconds: float,
) -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    for name, model in multiclass_models.items():
        path = MODELS_DIR / f"{name}.joblib"
        joblib.dump(model, path, compress=3)
        logger.info("Saved  %-30s  %.1f MB", path.name, path.stat().st_size / 1024 / 1024)

    for name, model in binary_models.items():
        path = MODELS_DIR / f"{name}.joblib"
        joblib.dump(model, path, compress=3)
        logger.info("Saved  %-30s  %.1f MB", path.name, path.stat().st_size / 1024 / 1024)

    joblib.dump(kmeans, MODELS_DIR / "kmeans.joblib", compress=3)
    joblib.dump(imputer, MODELS_DIR / "imputer.joblib", compress=3)
    joblib.dump(scaler, MODELS_DIR / "scaler.joblib", compress=3)

    (MODELS_DIR / "feature_names.json").write_text(json.dumps(feature_names, indent=2))
    (MODELS_DIR / "class_names.json").write_text(json.dumps(class_names, indent=2))
    (MODELS_DIR / "constant_cols.json").write_text(json.dumps(constant_cols, indent=2))
    (MODELS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2))
    (MODELS_DIR / "metrics_binary.json").write_text(json.dumps(metrics_binary, indent=2))
    (MODELS_DIR / "cv_metrics.json").write_text(json.dumps(cv_metrics, indent=2))

    np.savez_compressed(
        MODELS_DIR / "split_indices.npz",
        train_idx=train_idx, test_idx=test_idx,
    )

    metadata = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "runtime_seconds": round(runtime_seconds, 2),
        "dataset": dataset_info,
        "multiclass_models": sorted(multiclass_models.keys()),
        "binary_models": sorted(binary_models.keys()),
        "n_features": len(feature_names),
        "n_classes": len(class_names),
        "class_names": class_names,
        "random_state": RANDOM_STATE,
        "balancing": {
            "benign_cap": BENIGN_CAP,
            "attack_cap": ATTACK_CAP,
            "smote_floor": SMOTE_FLOOR,
            "infiltration_target": INFILTRATION_TARGET,
        },
        "cross_validation": {"folds": CV_FOLDS, "models": list(CV_MODELS)},
    }
    (MODELS_DIR / "training_metadata.json").write_text(json.dumps(metadata, indent=2))
    logger.info("All artifacts saved → %s", MODELS_DIR)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    overall_start = time.time()

    logger.info("=" * 64)
    logger.info("NetGuard — ML Training Pipeline (v2)")
    logger.info("=" * 64)

    # 1. Load + structural clean (NaN preserved)
    logger.info("--- Phase 1/9: Load & Structural Clean ---")
    df, constant_cols = load_cicids2017_raw(DATA_DIR)

    # 2. Encode labels and build feature matrix (still has NaN)
    logger.info("--- Phase 2/9: Encode Labels & Build Feature Matrix ---")
    y_binary, y_multi, class_names, df = encode_labels(df)
    X, feature_names = get_feature_matrix(df)
    n_classes = len(class_names)
    logger.info(
        "Dataset: %d samples  |  %d features  |  %d classes",
        X.shape[0], X.shape[1], n_classes,
    )
    del df  # free memory

    # 3. Stratified split — split BEFORE any value-level imputation
    logger.info("--- Phase 3/9: Stratified Train/Test Split (80/20) ---")
    X_train, X_test, y_train, y_test, train_idx, test_idx = split_data(X, y_multi)
    n_train_original = len(X_train)
    del X, y_multi, y_binary

    # 4. Fit median imputer on TRAIN only — no leakage
    logger.info("--- Phase 4/9: Fit Median Imputer (train-only) ---")
    imputer, X_train = fit_imputer(X_train)
    X_test = imputer.transform(X_test)

    # 5. Fit scaler on full unbalanced training data
    logger.info("--- Phase 5/9: Fit StandardScaler ---")
    scaler = StandardScaler().fit(X_train)
    X_train_scaled_full = scaler.transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    del X_train, X_test

    # 6. K-Means on FULL benign training data (before undersampling) —
    #    must happen before we balance, since balancing destroys the full
    #    benign distribution.
    logger.info("--- Phase 6/9: Train K-Means on FULL benign train ---")
    benign_idx = class_names.index("BENIGN")
    kmeans = train_kmeans_full_benign(
        X_train_scaled_full, y_train, benign_idx, n_clusters=n_classes,
    )

    # 7. Balance the (scaled) training set
    logger.info("--- Phase 7/9: Balance Training Set ---")
    X_train_bal, y_train_bal = balance_training_set(
        X_train_scaled_full, y_train, class_names,
    )
    del X_train_scaled_full, y_train

    # 8a. Multi-class training on the balanced set
    logger.info("--- Phase 8a/9: Train Multi-class Models ---")
    multiclass_models, metrics = train_multiclass_models(
        X_train_bal, y_train_bal,
        X_test_scaled, y_test,
        class_names,
    )

    # 8b. Binary RF + XGBoost on the SAME balanced features (with binary labels)
    logger.info("--- Phase 8b/9: Train Binary Gate Models (RF + XGBoost) ---")
    y_train_bin = (y_train_bal != benign_idx).astype(np.int8)
    y_test_bin = (y_test != benign_idx).astype(np.int8)
    binary_models, metrics_binary = train_binary_models(
        X_train_bal, y_train_bin,
        X_test_scaled, y_test_bin,
    )

    # 8c. 5-fold CV on RF + XGBoost (multi-class) for confidence intervals
    logger.info("--- Phase 8c/9: Cross-validation on RF + XGBoost ---")
    cv_metrics = cross_validate_top_models(X_train_bal, y_train_bal, n_classes)

    # 9. Save everything
    logger.info("--- Phase 9/9: Save Artifacts ---")
    dataset_info = {
        "source": "CICIDS2017",
        "kaggle_slug": "chethuhn/network-intrusion-dataset",
        "total_samples_after_preprocessing": int(n_train_original + len(X_test_scaled)),
        "train_samples_original": int(n_train_original),
        "train_samples_balanced": int(len(X_train_bal)),
        "test_samples": int(len(X_test_scaled)),
    }
    runtime_seconds = time.time() - overall_start
    save_artifacts(
        multiclass_models, binary_models, kmeans,
        imputer, scaler,
        feature_names, class_names, constant_cols,
        metrics, metrics_binary, cv_metrics,
        train_idx, test_idx,
        dataset_info, runtime_seconds,
    )

    # Summary table
    logger.info("")
    logger.info("=" * 76)
    logger.info("COMPLETE  (%.1f min total)", runtime_seconds / 60)
    logger.info("=" * 76)
    logger.info(
        "%-22s  %8s  %10s  %10s  %12s  %7s",
        "Model", "Accuracy", "F1 macro", "F1 binary*", "Inf ms/flow", "Fit s",
    )
    logger.info("-" * 76)
    for name, m in metrics.items():
        logger.info(
            "%-22s  %8.4f  %10.4f  %10.4f  %12.4f  %7.1f",
            name, m["accuracy"], m["f1_macro"],
            m["f1_binary_collapsed"], m["inference_ms_per_flow"],
            m["training_seconds"],
        )
    logger.info("-" * 76)
    logger.info("Binary gate models (dedicated):")
    for name, m in metrics_binary.items():
        logger.info(
            "  %-20s  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f",
            name, m["accuracy"], m["precision"], m["recall"], m["f1"],
        )
    logger.info("-" * 76)
    logger.info("5-fold CV (multi-class):")
    for name, c in cv_metrics.items():
        logger.info(
            "  %-20s  acc=%.4f±%.4f  f1_macro=%.4f±%.4f",
            name,
            c["accuracy_mean"], c["accuracy_std"],
            c["f1_macro_mean"], c["f1_macro_std"],
        )
    logger.info("=" * 76)
    logger.info("Artifacts: %s", MODELS_DIR)
    logger.info("Next: run cross-year evaluation with `python backend/app/ml/evaluate.py`")


if __name__ == "__main__":
    main()
