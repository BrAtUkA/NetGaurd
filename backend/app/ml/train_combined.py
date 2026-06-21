"""
NetGuard - Track B training pipeline (combined 2017+2018 corpus).

This is the *production* training pipeline. It trains on the combined 2017
plus 2018 (training-day subset) corpus, applies Gaussian-noise feature
augmentation for distribution-shift robustness, and uses Optuna-tuned
hyperparameters for RF and XGBoost.

Track A (the original ``train.py``) remains unchanged - it produces the
2017-only baseline that powers the cross-year drift finding. Track B is
what the live dashboard runs against real traffic.

Differences from Track A:
    - Loads combined 2017+2018 train-day corpus via load_combined_corpus_raw
    - Holds out 2018 days 02-28 / 03-01 / 03-02 - never seen in training
    - Applies Gaussian noise augmentation: every training row appears once
      original + once with ~5%-of-feature-std noise, 2x augmented training
      set. Forces models to learn smoother decision boundaries that are
      robust to small feature perturbations (the kind you get from a
      different lab capture environment).
    - Uses tuned hyperparameters for RF / XGBoost from best_params.json
      (produced by tune.py)
    - Saves all artifacts to models_b/ instead of models/

    Usage:
        python backend/app/ml/tune.py            # produces best_params.json
        python backend/app/ml/train_combined.py  # this file
"""

import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# UTF-8 stdout/stderr - see train.py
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
    load_combined_corpus_raw,
    prepare_holdout_2018,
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

MODELS_B_DIR = Path(__file__).parent / "models_b"
DATA_DIR_2017 = _BACKEND_DIR / "data" / "cicids2017"
DATA_DIR_2018 = _BACKEND_DIR / "data" / "cicids2018"
RANDOM_STATE = 42

# Larger caps than Track A because the combined corpus has ~1.6x more rows
# and we want every class better represented before SMOTE.
BENIGN_CAP = 300_000
ATTACK_CAP = 50_000
SMOTE_FLOOR = 5_000
INFILTRATION_TARGET = 1_000

CV_FOLDS = 5

# Per-model training subsample for runtime-bound models.
TRAINING_SUBSAMPLES = {
    "svm": 100_000,
    "knn": 50_000,
}

# Gaussian noise augmentation. std_fraction is multiplied by per-feature
# std of the scaled training data; noise is added to each augmentation copy.
NOISE_STD_FRACTION = 0.05
NOISE_AUG_COPIES = 1   # 1 means: original + 1 noisy copy = 2x training data

# 2018 sample cap per training day (Track B uses 7 days). At 200K each =
# ~1.4M 2018 rows in the combined pool. Tweak if memory constrained.
SAMPLE_PER_FILE_2018 = 200_000


# ---------------------------------------------------------------------------
# Tuned hyperparameters loader
# ---------------------------------------------------------------------------

def load_best_params() -> tuple[dict, dict] | tuple[None, None]:
    """Load best params from tune.py output. Returns (rf_params, xgb_params)."""
    p = MODELS_B_DIR / "best_params.json"
    if not p.exists():
        logger.warning(
            "best_params.json not found at %s - falling back to defaults. "
            "Run `python backend/app/ml/tune.py` first for best results.",
            p,
        )
        return None, None
    data = json.loads(p.read_text())
    return data["random_forest"]["best_params"], data["xgboost"]["best_params"]


# ---------------------------------------------------------------------------
# Helpers reused / adapted from train.py
# ---------------------------------------------------------------------------

def _stratified_subsample(X, y, target_size):
    if len(X) <= target_size:
        return X, y
    keep, _ = train_test_split(
        np.arange(len(X)),
        train_size=target_size,
        random_state=RANDOM_STATE,
        stratify=y,
    )
    return X[keep], y[keep]


def add_gaussian_noise(
    X: np.ndarray, y: np.ndarray,
    std_fraction: float = NOISE_STD_FRACTION,
    n_copies: int = NOISE_AUG_COPIES,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Concatenate ``n_copies`` Gaussian-noised copies onto the original (X, y).

    The noise std for each feature is std_fraction * X[:, j].std(). After
    StandardScaler the per-feature std is ~1, so std_fraction directly equals
    the noise magnitude in standardised units (~5%).

    This is the primary domain-shift-robustness lever: it forces models to
    learn decision boundaries that don't depend on exact feature values, so
    a slightly different lab capture (or live traffic) is less likely to
    fall on the wrong side of a sharp boundary.
    """
    if n_copies <= 0:
        return X, y
    rng = np.random.default_rng(RANDOM_STATE)
    feature_std = X.std(axis=0, keepdims=True)
    feature_std[feature_std == 0] = 1.0  # safety
    noise_scale = std_fraction * feature_std

    noisy_X = []
    noisy_y = []
    for _ in range(n_copies):
        noise = rng.standard_normal(X.shape).astype(X.dtype) * noise_scale
        noisy_X.append((X + noise).astype(X.dtype))
        noisy_y.append(y.copy())
    X_aug = np.concatenate([X] + noisy_X, axis=0)
    y_aug = np.concatenate([y] + noisy_y, axis=0)
    logger.info(
        "Noise augmentation: %d -> %d rows (std_fraction=%.3f, copies=%d)",
        len(X), len(X_aug), std_fraction, n_copies,
    )
    return X_aug, y_aug


def split_data(X, y):
    indices = np.arange(len(X), dtype=np.int64)
    tr, te = train_test_split(
        indices, test_size=0.20, random_state=RANDOM_STATE, stratify=y,
    )
    return X[tr], X[te], y[tr], y[te], tr, te


def fit_imputer(X_train):
    imp = SimpleImputer(strategy="median", copy=False)
    Xi = imp.fit_transform(X_train)
    return imp, Xi


def balance_training_set(X_train, y_train, class_names):
    n = len(class_names)
    benign_idx = class_names.index("BENIGN")
    counts = np.bincount(y_train.astype(int), minlength=n)
    logger.info("Class distribution before balancing:")
    for i, c in enumerate(class_names):
        logger.info("  [%d] %-15s  %d", i, c, counts[i])

    under = {}
    for i, c in enumerate(counts):
        if c == 0:
            continue
        if i == benign_idx and c > BENIGN_CAP:
            under[i] = BENIGN_CAP
        elif i != benign_idx and c > ATTACK_CAP:
            under[i] = ATTACK_CAP
    if under:
        rus = RandomUnderSampler(sampling_strategy=under, random_state=RANDOM_STATE)
        X_u, y_u = rus.fit_resample(X_train, y_train)
        logger.info("After undersampling: %d (was %d)", len(X_u), len(X_train))
    else:
        X_u, y_u = X_train, y_train

    uc = np.bincount(y_u.astype(int), minlength=n)
    majority = int(uc.max())
    targets = {}
    for i, c in enumerate(uc):
        if c == 0 or i == benign_idx:
            continue
        if c < SMOTE_FLOOR:
            t = INFILTRATION_TARGET if c < 100 else SMOTE_FLOOR
            targets[i] = min(t, majority)
    if targets:
        min_minority = min(uc[i] for i in targets if uc[i] > 0)
        k = min(5, int(min_minority) - 1)
        if k >= 1:
            sm = SMOTE(sampling_strategy=targets, k_neighbors=k, random_state=RANDOM_STATE)
            X_b, y_b = sm.fit_resample(X_u, y_u)
            logger.info("After SMOTE: %d", len(X_b))
        else:
            X_b, y_b = X_u, y_u
    else:
        X_b, y_b = X_u, y_u

    final = np.bincount(y_b.astype(int), minlength=n)
    logger.info("Class distribution after balancing:")
    for i, c in enumerate(class_names):
        logger.info("  [%d] %-15s  %d", i, c, final[i])
    return X_b, y_b


# ---------------------------------------------------------------------------
# Models with tuned params
# ---------------------------------------------------------------------------

def build_supervised_models(n_classes: int, rf_params: dict | None, xgb_params: dict | None) -> dict:
    rf_kw = dict(
        n_estimators=100, class_weight="balanced",
        n_jobs=-1, random_state=RANDOM_STATE,
    )
    if rf_params:
        rf_kw.update({k: v for k, v in rf_params.items() if k != "class_weight"})
        rf_kw["class_weight"] = "balanced"

    xgb_kw = dict(
        n_estimators=300, max_depth=8, learning_rate=0.1,
        objective="multi:softprob", num_class=n_classes,
        device="cuda", tree_method="hist", eval_metric="mlogloss",
        early_stopping_rounds=20,
        random_state=RANDOM_STATE, verbosity=0,
    )
    if xgb_params:
        xgb_kw.update(xgb_params)
        xgb_kw["objective"] = "multi:softprob"
        xgb_kw["num_class"] = n_classes
        xgb_kw["device"] = "cuda"
        xgb_kw["tree_method"] = "hist"
        xgb_kw["eval_metric"] = "mlogloss"
        xgb_kw["early_stopping_rounds"] = 20

    return {
        "logistic_regression": LogisticRegression(
            max_iter=2000, solver="lbfgs", C=1.0,
            class_weight="balanced", random_state=RANDOM_STATE,
        ),
        "decision_tree": DecisionTreeClassifier(
            max_depth=20, class_weight="balanced", random_state=RANDOM_STATE,
        ),
        "decision_tree_shallow": DecisionTreeClassifier(
            max_depth=6, class_weight="balanced", random_state=RANDOM_STATE,
        ),
        "random_forest": RandomForestClassifier(**rf_kw),
        "knn": KNeighborsClassifier(n_neighbors=5, n_jobs=-1, algorithm="ball_tree"),
        "svm": CalibratedClassifierCV(
            LinearSVC(max_iter=10_000, class_weight="balanced",
                      random_state=RANDOM_STATE, dual="auto"),
            cv=3, n_jobs=3,
        ),
        "xgboost": xgb.XGBClassifier(**xgb_kw),
    }


def build_binary_models(rf_params: dict | None, xgb_params: dict | None) -> dict:
    rf_kw = dict(
        n_estimators=100, class_weight="balanced",
        n_jobs=-1, random_state=RANDOM_STATE,
    )
    if rf_params:
        rf_kw.update({k: v for k, v in rf_params.items() if k != "class_weight"})
        rf_kw["class_weight"] = "balanced"

    xgb_kw = dict(
        n_estimators=300, max_depth=8, learning_rate=0.1,
        objective="binary:logistic",
        device="cuda", tree_method="hist", eval_metric="logloss",
        early_stopping_rounds=20,
        random_state=RANDOM_STATE, verbosity=0,
    )
    if xgb_params:
        xgb_kw.update(xgb_params)
        xgb_kw["objective"] = "binary:logistic"
        xgb_kw["device"] = "cuda"
        xgb_kw["tree_method"] = "hist"
        xgb_kw["eval_metric"] = "logloss"
        xgb_kw["early_stopping_rounds"] = 20
        xgb_kw.pop("num_class", None)

    return {
        "random_forest_binary": RandomForestClassifier(**rf_kw),
        "xgboost_binary": xgb.XGBClassifier(**xgb_kw),
    }


# ---------------------------------------------------------------------------
# Training and evaluation
# ---------------------------------------------------------------------------

def _fit_with_optional_eval(model, X_train, y_train, X_test, y_test):
    if isinstance(model, xgb.XGBClassifier):
        model.fit(X_train, y_train, eval_set=[(X_test, y_test)], verbose=False)
    else:
        model.fit(X_train, y_train)
    return model


def train_multiclass(X_train, y_train, X_test, y_test, class_names, rf_params, xgb_params):
    models = build_supervised_models(len(class_names), rf_params, xgb_params)
    trained, metrics = {}, {}
    benign_idx = class_names.index("BENIGN")

    for name, model in models.items():
        if name in TRAINING_SUBSAMPLES:
            X_fit, y_fit = _stratified_subsample(X_train, y_train, TRAINING_SUBSAMPLES[name])
            logger.info(
                "[%s] Subsampled to %d (from %d)",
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
        per_flow_ms = (infer_secs / max(len(X_test), 1)) * 1000

        acc = accuracy_score(y_test, y_pred)
        f1m = f1_score(y_test, y_pred, average="macro", zero_division=0)
        f1w = f1_score(y_test, y_pred, average="weighted", zero_division=0)
        y_bin_t = (y_test != benign_idx).astype(int)
        y_bin_p = (y_pred != benign_idx).astype(int)
        f1b = f1_score(y_bin_t, y_bin_p, zero_division=0)

        report = classification_report(
            y_test, y_pred, target_names=class_names,
            output_dict=True, zero_division=0,
        )

        logger.info(
            "[%s] acc=%.4f  f1_macro=%.4f  f1_binary=%.4f  fit=%.1fs  infer=%.2fms/flow",
            name, acc, f1m, f1b, train_secs, per_flow_ms,
        )
        metrics[name] = {
            "accuracy": round(acc, 6),
            "f1_macro": round(f1m, 6),
            "f1_weighted": round(f1w, 6),
            "f1_binary_collapsed": round(f1b, 6),
            "training_seconds": round(train_secs, 2),
            "inference_ms_per_flow": round(per_flow_ms, 4),
            "per_class": {
                cls: {k: round(v, 6) for k, v in report[cls].items()}
                for cls in class_names if cls in report
            },
        }
        trained[name] = model
    return trained, metrics


def train_binary(X_train, y_train_b, X_test, y_test_b, rf_params, xgb_params):
    models = build_binary_models(rf_params, xgb_params)
    trained, metrics = {}, {}
    for name, model in models.items():
        logger.info("[%s] Training (binary) ...", name)
        t0 = time.time()
        model = _fit_with_optional_eval(model, X_train, y_train_b, X_test, y_test_b)
        train_secs = time.time() - t0
        y_pred = model.predict(X_test)
        acc = accuracy_score(y_test_b, y_pred)
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_test_b, y_pred, average="binary", zero_division=0,
        )
        logger.info(
            "[%s] acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f  fit=%.1fs",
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


def cross_validate(X_train, y_train, n_classes, rf_params, xgb_params):
    cv_metrics = {}
    skf = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=RANDOM_STATE)

    rf_kw = dict(n_estimators=100, class_weight="balanced",
                 n_jobs=-1, random_state=RANDOM_STATE)
    if rf_params:
        rf_kw.update({k: v for k, v in rf_params.items() if k != "class_weight"})
        rf_kw["class_weight"] = "balanced"

    xgb_kw = dict(
        n_estimators=300, max_depth=8, learning_rate=0.1,
        objective="multi:softprob", num_class=n_classes,
        device="cuda", tree_method="hist", eval_metric="mlogloss",
        random_state=RANDOM_STATE, verbosity=0,
    )
    if xgb_params:
        xgb_kw.update(xgb_params)
        xgb_kw["objective"] = "multi:softprob"
        xgb_kw["num_class"] = n_classes
        xgb_kw["device"] = "cuda"
        xgb_kw["tree_method"] = "hist"
        xgb_kw["eval_metric"] = "mlogloss"

    candidates = {
        "random_forest": (RandomForestClassifier, rf_kw),
        "xgboost": (xgb.XGBClassifier, xgb_kw),
    }

    for name, (cls, kw) in candidates.items():
        logger.info("[CV] Running %d-fold for %s ...", CV_FOLDS, name)
        accs, f1ms, f1ws = [], [], []
        for fi, (tr, va) in enumerate(skf.split(X_train, y_train)):
            t0 = time.time()
            model = cls(**kw)
            model.fit(X_train[tr], y_train[tr])
            y_pred = model.predict(X_train[va])
            fa = accuracy_score(y_train[va], y_pred)
            fm = f1_score(y_train[va], y_pred, average="macro", zero_division=0)
            fw = f1_score(y_train[va], y_pred, average="weighted", zero_division=0)
            accs.append(fa); f1ms.append(fm); f1ws.append(fw)
            logger.info("  fold %d/%d  acc=%.4f  f1_macro=%.4f  (%.1fs)",
                        fi + 1, CV_FOLDS, fa, fm, time.time() - t0)
        cv_metrics[name] = {
            "folds": CV_FOLDS,
            "accuracy_mean": round(float(np.mean(accs)), 6),
            "accuracy_std": round(float(np.std(accs)), 6),
            "f1_macro_mean": round(float(np.mean(f1ms)), 6),
            "f1_macro_std": round(float(np.std(f1ms)), 6),
            "f1_weighted_mean": round(float(np.mean(f1ws)), 6),
            "f1_weighted_std": round(float(np.std(f1ws)), 6),
        }
    return cv_metrics


# ---------------------------------------------------------------------------
# Held-out 2018 evaluation (the never-seen days)
# ---------------------------------------------------------------------------

def evaluate_on_holdout(
    multiclass_models, binary_models,
    feature_names, class_names, constant_cols,
    imputer, scaler,
):
    logger.info("--- Evaluating on held-out 2018 days (never seen) ---")
    X, y_bin, y_mc, present = prepare_holdout_2018(
        DATA_DIR_2018, feature_names, class_names, constant_cols,
        sample_per_file=100_000,
    )
    X = imputer.transform(X)
    X = scaler.transform(X)
    logger.info("Holdout matrix: %d samples x %d features", X.shape[0], X.shape[1])

    benign_idx = class_names.index("BENIGN")
    mc_results = {}
    for name, model in multiclass_models.items():
        y_pred = model.predict(X)
        acc = accuracy_score(y_mc, y_pred)
        f1m_present = f1_score(
            y_mc, y_pred,
            labels=[class_names.index(c) for c in present],
            average="macro", zero_division=0,
        )
        f1m = f1_score(y_mc, y_pred, average="macro", zero_division=0)
        f1b = f1_score(
            (y_mc != benign_idx).astype(int),
            (y_pred != benign_idx).astype(int),
            zero_division=0,
        )
        logger.info(
            "[%s] holdout  acc=%.4f  f1_macro=%.4f  f1_present=%.4f  f1_binary=%.4f",
            name, acc, f1m, f1m_present, f1b,
        )
        mc_results[name] = {
            "accuracy": round(acc, 6),
            "f1_macro": round(f1m, 6),
            "f1_macro_present_only": round(f1m_present, 6),
            "f1_binary_collapsed": round(f1b, 6),
        }

    bin_results = {}
    for name, model in binary_models.items():
        y_pred = model.predict(X)
        acc = accuracy_score(y_bin, y_pred)
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_bin, y_pred, average="binary", zero_division=0,
        )
        logger.info("[%s] holdout  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f",
                    name, acc, prec, rec, f1)
        bin_results[name] = {
            "accuracy": round(acc, 6),
            "precision": round(prec, 6),
            "recall": round(rec, 6),
            "f1": round(f1, 6),
        }

    return {
        "n_samples": int(X.shape[0]),
        "present_classes": present,
        "multiclass": mc_results,
        "binary": bin_results,
    }


# ---------------------------------------------------------------------------
# Save
# ---------------------------------------------------------------------------

def save_artifacts(
    multiclass_models, binary_models, kmeans, imputer, scaler,
    feature_names, class_names, constant_cols,
    metrics, metrics_binary, cv_metrics, holdout_metrics,
    train_idx, test_idx, dataset_info, runtime_seconds,
    rf_params, xgb_params,
):
    MODELS_B_DIR.mkdir(parents=True, exist_ok=True)
    for name, m in multiclass_models.items():
        path = MODELS_B_DIR / f"{name}.joblib"
        joblib.dump(m, path, compress=3)
        logger.info("Saved  %-30s  %.1f MB", path.name, path.stat().st_size / 1024 / 1024)
    for name, m in binary_models.items():
        path = MODELS_B_DIR / f"{name}.joblib"
        joblib.dump(m, path, compress=3)
        logger.info("Saved  %-30s  %.1f MB", path.name, path.stat().st_size / 1024 / 1024)
    joblib.dump(kmeans, MODELS_B_DIR / "kmeans.joblib", compress=3)
    joblib.dump(imputer, MODELS_B_DIR / "imputer.joblib", compress=3)
    joblib.dump(scaler, MODELS_B_DIR / "scaler.joblib", compress=3)

    (MODELS_B_DIR / "feature_names.json").write_text(json.dumps(feature_names, indent=2))
    (MODELS_B_DIR / "class_names.json").write_text(json.dumps(class_names, indent=2))
    (MODELS_B_DIR / "constant_cols.json").write_text(json.dumps(constant_cols, indent=2))
    (MODELS_B_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2))
    (MODELS_B_DIR / "metrics_binary.json").write_text(json.dumps(metrics_binary, indent=2))
    (MODELS_B_DIR / "cv_metrics.json").write_text(json.dumps(cv_metrics, indent=2))
    (MODELS_B_DIR / "metrics_holdout_2018.json").write_text(json.dumps(holdout_metrics, indent=2))
    np.savez_compressed(
        MODELS_B_DIR / "split_indices.npz",
        train_idx=train_idx, test_idx=test_idx,
    )

    metadata = {
        "track": "B",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "runtime_seconds": round(runtime_seconds, 2),
        "dataset": dataset_info,
        "balancing": {
            "benign_cap": BENIGN_CAP,
            "attack_cap": ATTACK_CAP,
            "smote_floor": SMOTE_FLOOR,
            "infiltration_target": INFILTRATION_TARGET,
        },
        "augmentation": {
            "noise_std_fraction": NOISE_STD_FRACTION,
            "noise_aug_copies": NOISE_AUG_COPIES,
        },
        "tuned_hyperparameters_used": {
            "random_forest": rf_params or "defaults (best_params.json missing)",
            "xgboost": xgb_params or "defaults (best_params.json missing)",
        },
        "n_features": len(feature_names),
        "n_classes": len(class_names),
        "class_names": class_names,
    }
    (MODELS_B_DIR / "training_metadata.json").write_text(json.dumps(metadata, indent=2))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    overall_start = time.time()
    logger.info("=" * 64)
    logger.info("NetGuard - Track B Training (combined 2017+2018 corpus)")
    logger.info("=" * 64)

    # 0. Load tuned hyperparameters
    rf_params, xgb_params = load_best_params()
    if rf_params:
        logger.info("Loaded tuned RF params: %s", rf_params)
    if xgb_params:
        logger.info("Loaded tuned XGB params: %s", xgb_params)

    # 1. Load combined corpus
    logger.info("--- Phase 1/10: Load combined corpus ---")
    df, constant_cols = load_combined_corpus_raw(
        DATA_DIR_2017, DATA_DIR_2018,
        sample_per_file_2018=SAMPLE_PER_FILE_2018,
    )

    # 2. Encode labels and build feature matrix
    logger.info("--- Phase 2/10: Encode labels ---")
    y_binary, y_multi, class_names, df = encode_labels(df)
    X, feature_names = get_feature_matrix(df)
    n_classes = len(class_names)
    logger.info(
        "Combined: %d samples  |  %d features  |  %d classes",
        X.shape[0], X.shape[1], n_classes,
    )
    del df

    # 3. Stratified split
    logger.info("--- Phase 3/10: Stratified split (80/20) ---")
    X_train, X_test, y_train, y_test, train_idx, test_idx = split_data(X, y_multi)
    n_train_orig = len(X_train)
    del X, y_binary, y_multi

    # 4. Fit imputer on train only
    logger.info("--- Phase 4/10: Fit imputer (train-only) ---")
    imputer, X_train = fit_imputer(X_train)
    X_test = imputer.transform(X_test)

    # 5. Fit scaler on full unbalanced train
    logger.info("--- Phase 5/10: Fit StandardScaler ---")
    scaler = StandardScaler().fit(X_train)
    X_train_full = scaler.transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    del X_train, X_test

    # 6. K-Means on full benign train
    logger.info("--- Phase 6/10: K-Means on full benign train ---")
    benign_idx = class_names.index("BENIGN")
    X_benign = X_train_full[y_train == benign_idx]
    logger.info("[kmeans] Training on %d benign samples ...", len(X_benign))
    t0 = time.time()
    kmeans = MiniBatchKMeans(
        n_clusters=n_classes, random_state=RANDOM_STATE,
        n_init=10, batch_size=10_000, max_iter=300,
    )
    kmeans.fit(X_benign)
    logger.info("[kmeans] Done in %.1fs", time.time() - t0)

    # 7. Balance training set
    logger.info("--- Phase 7/10: Balance training set ---")
    X_bal, y_bal = balance_training_set(X_train_full, y_train, class_names)
    del X_train_full, y_train

    # 8. Gaussian-noise augmentation
    logger.info("--- Phase 8/10: Gaussian noise augmentation ---")
    X_aug, y_aug = add_gaussian_noise(X_bal, y_bal)
    del X_bal, y_bal

    # 9. Training (multi-class, binary, CV)
    logger.info("--- Phase 9/10: Train multi-class models ---")
    multiclass_models, metrics = train_multiclass(
        X_aug, y_aug, X_test_scaled, y_test, class_names, rf_params, xgb_params,
    )

    logger.info("--- Phase 9b/10: Train binary gate models ---")
    y_train_b = (y_aug != benign_idx).astype(np.int8)
    y_test_b = (y_test != benign_idx).astype(np.int8)
    binary_models, metrics_binary = train_binary(
        X_aug, y_train_b, X_test_scaled, y_test_b, rf_params, xgb_params,
    )

    logger.info("--- Phase 9c/10: 5-fold CV (RF + XGBoost) ---")
    cv_metrics = cross_validate(X_aug, y_aug, n_classes, rf_params, xgb_params)

    # Held-out 2018 evaluation
    holdout_metrics = evaluate_on_holdout(
        multiclass_models, binary_models,
        feature_names, class_names, constant_cols,
        imputer, scaler,
    )

    # 10. Save artifacts
    logger.info("--- Phase 10/10: Save artifacts ---")
    dataset_info = {
        "source": "CICIDS2017 + CIC-IDS2018 (training days only)",
        "train_days_2018": ["02-14", "02-15", "02-16", "02-20", "02-21", "02-22", "02-23"],
        "holdout_days_2018": ["02-28", "03-01", "03-02"],
        "sample_per_file_2018": SAMPLE_PER_FILE_2018,
        "train_samples_original": int(n_train_orig),
        "train_samples_balanced": int(len(X_aug) // (1 + NOISE_AUG_COPIES)),
        "train_samples_augmented": int(len(X_aug)),
        "test_samples": int(len(X_test_scaled)),
    }
    runtime_seconds = time.time() - overall_start
    save_artifacts(
        multiclass_models, binary_models, kmeans, imputer, scaler,
        feature_names, class_names, constant_cols,
        metrics, metrics_binary, cv_metrics, holdout_metrics,
        train_idx, test_idx, dataset_info, runtime_seconds,
        rf_params, xgb_params,
    )

    logger.info("")
    logger.info("=" * 76)
    logger.info("TRACK B COMPLETE  (%.1f min total)", runtime_seconds / 60)
    logger.info("=" * 76)
    logger.info("In-distribution test (mixed 2017+2018):")
    logger.info("  %-22s  %8s  %10s  %10s", "Model", "Accuracy", "F1 macro", "F1 binary*")
    for name, m in metrics.items():
        logger.info("  %-22s  %8.4f  %10.4f  %10.4f",
                    name, m["accuracy"], m["f1_macro"], m["f1_binary_collapsed"])
    logger.info("")
    logger.info("Binary gate (operational):")
    for name, m in metrics_binary.items():
        logger.info("  %-22s  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f",
                    name, m["accuracy"], m["precision"], m["recall"], m["f1"])
    logger.info("")
    logger.info("Held-out 2018 days (never seen, generalisation test):")
    for name, m in holdout_metrics["multiclass"].items():
        logger.info("  %-22s  acc=%.4f  f1_macro=%.4f  f1_binary=%.4f",
                    name, m["accuracy"], m["f1_macro"], m["f1_binary_collapsed"])
    for name, m in holdout_metrics["binary"].items():
        logger.info("  %-22s  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f",
                    name, m["accuracy"], m["precision"], m["recall"], m["f1"])
    logger.info("=" * 76)
    logger.info("Artifacts: %s", MODELS_B_DIR)


if __name__ == "__main__":
    main()
