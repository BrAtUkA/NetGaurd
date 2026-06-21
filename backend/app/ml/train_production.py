"""
NetGuard - Track C (production) training pipeline.

This is the **deployment** model. It trains a focused operational stack -
XGBoost multi-class, XGBoost binary, K-Means anomaly - on the *full*
combined 2017+2018 corpus with no temporal holdout. Track A and Track B
keep their holdout-based generalisation stories for the report; Track C
exists purely to give the live dashboard the strongest possible model.

Differences from Track B (`train_combined.py`):
    - No RF / KNN / SVM / LR / decision-tree training (they're not deployed)
    - No 5-fold CV (we have CV results from Track B already)
    - Uses ALL 2018 days (training days + previously-held-out days)
    - Stronger per-class sample weights for Bot / Infiltration / WebAttack
      to attack the rare-class recall weakness
    - Reserves a 3% stratified slice purely for downstream threshold
      tuning and probability calibration (see `tune_thresholds.py`).
      The 3% is NOT used as a holdout for cross-year claims - those
      remain Track A and Track B's responsibility.

Outputs to `backend/app/ml/models_c/`:
    xgboost.joblib              tuned multi-class XGBoost
    xgboost_binary.joblib       tuned binary gate
    kmeans.joblib               anomaly model on full benign
    imputer.joblib, scaler.joblib
    feature_names.json, class_names.json, constant_cols.json
    metrics.json                metrics on the 3% threshold-tuning slice (sanity only)
    calibration_holdout.npz     X, y_multi, y_binary on the 3% slice for tune_thresholds.py
    training_metadata.json
"""

import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# UTF-8 stdout/stderr - Windows cp1252 console drops non-ASCII log lines otherwise
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import joblib
import numpy as np
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from sklearn.cluster import MiniBatchKMeans
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
import xgboost as xgb

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))
from app.ml.preprocess import (  # noqa: E402
    encode_labels,
    get_feature_matrix,
    load_combined_corpus_raw,
    load_cicids2018_filtered,
    deduplicate_raw,
    clean_structural,
    CICIDS2018_TRAIN_DAYS,
    CICIDS2018_HOLDOUT_DAYS,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

MODELS_C_DIR = Path(__file__).parent / "models_c"
MODELS_B_DIR = Path(__file__).parent / "models_b"
DATA_DIR_2017 = _BACKEND_DIR / "data" / "cicids2017"
DATA_DIR_2018 = _BACKEND_DIR / "data" / "cicids2018"
RANDOM_STATE = 42

# Balancing caps - same as Track B since the corpus size is similar
BENIGN_CAP = 300_000
ATTACK_CAP = 50_000
SMOTE_FLOOR = 5_000
INFILTRATION_TARGET = 1_000

# Augmentation
NOISE_STD_FRACTION = 0.05
NOISE_AUG_COPIES = 1

# 2018 row caps - higher than Track B since we want all-data coverage
SAMPLE_PER_FILE_2018 = 250_000

# Reserved slice for downstream threshold tuning + calibration (NOT a holdout
# for cross-year claims). Stratified by multi-class label.
TUNING_SLICE_FRACTION = 0.03

# Per-class sample-weight multipliers stacked on top of sklearn's 'balanced'
# weighting. Boosts rare classes harder than balanced alone would.
RARE_CLASS_BOOSTS = {
    "BruteForce": 2.0,
    "WebAttack": 3.0,
    "Bot": 3.0,
    "Infiltration": 2.0,  # lowered from 5.0 — 5x caused over-prediction
                          # (calib f1=0.27, prec=0.18). 2x should give a more
                          # discriminative model with better precision.
}


# ---------------------------------------------------------------------------
# Load tuned hyperparameters from Track B's Optuna run
# ---------------------------------------------------------------------------

def load_xgb_params() -> dict | None:
    p = MODELS_B_DIR / "best_params.json"
    if not p.exists():
        logger.warning(
            "best_params.json not found at %s - falling back to defaults.",
            p,
        )
        return None
    return json.loads(p.read_text())["xgboost"]["best_params"]


# ---------------------------------------------------------------------------
# Combined corpus loader: 2017 + ALL 2018 days
# ---------------------------------------------------------------------------

def load_full_combined_corpus():
    """Load 2017 + every 2018 day (training + previously-held-out)."""
    all_days = list(CICIDS2018_TRAIN_DAYS) + list(CICIDS2018_HOLDOUT_DAYS)

    # Reuse Track B's loader for the 2017 + 2018-train portion
    df_main, _constant_cols_unused = load_combined_corpus_raw(
        DATA_DIR_2017, DATA_DIR_2018,
        train_days_2018=CICIDS2018_TRAIN_DAYS,
        sample_per_file_2018=SAMPLE_PER_FILE_2018,
    )

    # Now also load the holdout days as additional training data
    df_holdout = load_cicids2018_filtered(
        DATA_DIR_2018,
        day_filter=CICIDS2018_HOLDOUT_DAYS,
        sample_per_file=SAMPLE_PER_FILE_2018,
    )

    # Reconcile columns: take intersection
    feature_cols_main = set(df_main.columns) - {"Label"}
    feature_cols_hold = set(df_holdout.columns) - {"Label"}
    shared = sorted(feature_cols_main & feature_cols_hold)
    df_main = df_main[shared + ["Label"]]
    df_holdout = df_holdout[shared + ["Label"]]

    import pandas as pd
    combined = pd.concat([df_main, df_holdout], ignore_index=True)
    logger.info(
        "Full combined: %d (train) + %d (previously-holdout) = %d rows pre-clean",
        len(df_main), len(df_holdout), len(combined),
    )

    combined = deduplicate_raw(combined)
    combined, constant_cols = clean_structural(combined, drop_constant_cols=True)
    return combined, constant_cols


# ---------------------------------------------------------------------------
# Custom sample weights with rare-class boost
# ---------------------------------------------------------------------------

def custom_sample_weights(y: np.ndarray, class_names: list) -> np.ndarray:
    """
    sklearn 'balanced' base weights, multiplied by RARE_CLASS_BOOSTS for the
    minority classes that suffer most from out-of-distribution drift.
    """
    base = compute_sample_weight("balanced", y)
    boosts = np.ones(len(class_names), dtype=np.float32)
    for cls, mult in RARE_CLASS_BOOSTS.items():
        if cls in class_names:
            boosts[class_names.index(cls)] = mult
            logger.info("Rare-class boost: %s x%.1f", cls, mult)
    return (base * boosts[y]).astype(np.float32)


# ---------------------------------------------------------------------------
# Balancing + augmentation
# ---------------------------------------------------------------------------

def balance_training_set(X_train, y_train, class_names):
    n = len(class_names)
    benign_idx = class_names.index("BENIGN")
    counts = np.bincount(y_train.astype(int), minlength=n)
    logger.info("Pre-balance: %s", {class_names[i]: int(counts[i]) for i in range(n)})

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
        logger.info("Post-undersample: %d (was %d)", len(X_u), len(X_train))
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
            logger.info("Post-SMOTE: %d", len(X_b))
        else:
            X_b, y_b = X_u, y_u
    else:
        X_b, y_b = X_u, y_u

    final = np.bincount(y_b.astype(int), minlength=n)
    logger.info("Post-balance: %s", {class_names[i]: int(final[i]) for i in range(n)})
    return X_b, y_b


def add_gaussian_noise(X, y, std_fraction=NOISE_STD_FRACTION, n_copies=NOISE_AUG_COPIES):
    if n_copies <= 0:
        return X, y
    rng = np.random.default_rng(RANDOM_STATE)
    feature_std = X.std(axis=0, keepdims=True)
    feature_std[feature_std == 0] = 1.0
    noise_scale = std_fraction * feature_std

    parts_X = [X]
    parts_y = [y]
    for _ in range(n_copies):
        noise = rng.standard_normal(X.shape).astype(X.dtype) * noise_scale
        parts_X.append((X + noise).astype(X.dtype))
        parts_y.append(y.copy())
    X_aug = np.concatenate(parts_X, axis=0)
    y_aug = np.concatenate(parts_y, axis=0)
    logger.info("Noise aug: %d -> %d rows", len(X), len(X_aug))
    return X_aug, y_aug


# ---------------------------------------------------------------------------
# Build XGBoost models from tuned params
# ---------------------------------------------------------------------------

def build_xgboost_multi(n_classes: int, tuned: dict | None) -> xgb.XGBClassifier:
    kw = dict(
        n_estimators=300, max_depth=8, learning_rate=0.1,
        objective="multi:softprob", num_class=n_classes,
        device="cuda", tree_method="hist", eval_metric="mlogloss",
        early_stopping_rounds=20,
        random_state=RANDOM_STATE, verbosity=0,
    )
    if tuned:
        kw.update(tuned)
        kw["objective"] = "multi:softprob"
        kw["num_class"] = n_classes
        kw["device"] = "cuda"
        kw["tree_method"] = "hist"
        kw["eval_metric"] = "mlogloss"
        kw["early_stopping_rounds"] = 20
    return xgb.XGBClassifier(**kw)


def build_xgboost_binary(tuned: dict | None) -> xgb.XGBClassifier:
    kw = dict(
        n_estimators=300, max_depth=8, learning_rate=0.1,
        objective="binary:logistic",
        device="cuda", tree_method="hist", eval_metric="logloss",
        early_stopping_rounds=20,
        random_state=RANDOM_STATE, verbosity=0,
    )
    if tuned:
        kw.update(tuned)
        kw["objective"] = "binary:logistic"
        kw["device"] = "cuda"
        kw["tree_method"] = "hist"
        kw["eval_metric"] = "logloss"
        kw["early_stopping_rounds"] = 20
        kw.pop("num_class", None)
    return xgb.XGBClassifier(**kw)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    overall_start = time.time()
    logger.info("=" * 64)
    logger.info("NetGuard - Track C (Production) Training")
    logger.info("=" * 64)

    tuned_xgb = load_xgb_params()
    if tuned_xgb:
        logger.info("Using Track B Optuna params for XGBoost: %s", tuned_xgb)

    # 1. Load full corpus (2017 + ALL 2018 days)
    logger.info("--- Phase 1/8: Load full combined corpus (no holdout) ---")
    df, constant_cols = load_full_combined_corpus()

    # 2. Encode labels and build feature matrix
    logger.info("--- Phase 2/8: Encode labels ---")
    y_binary, y_multi, class_names, df = encode_labels(df)
    X, feature_names = get_feature_matrix(df)
    n_classes = len(class_names)
    logger.info(
        "Full corpus: %d samples, %d features, %d classes",
        X.shape[0], X.shape[1], n_classes,
    )
    logger.info("Class counts: %s",
                {class_names[i]: int((y_multi == i).sum()) for i in range(n_classes)})
    del df

    # 3. Reserve 3% stratified slice for downstream tuning/calibration
    logger.info("--- Phase 3/8: Reserve %d%% calibration slice ---", int(TUNING_SLICE_FRACTION * 100))
    train_idx, calib_idx = train_test_split(
        np.arange(len(X), dtype=np.int64),
        test_size=TUNING_SLICE_FRACTION,
        random_state=RANDOM_STATE,
        stratify=y_multi,
    )
    X_train, X_calib = X[train_idx], X[calib_idx]
    y_multi_train, y_multi_calib = y_multi[train_idx], y_multi[calib_idx]
    y_binary_train, y_binary_calib = y_binary[train_idx], y_binary[calib_idx]
    logger.info("Train: %d  |  Calibration slice: %d", len(X_train), len(X_calib))
    del X, y_multi, y_binary

    # 4. Imputer + scaler (fit on training only)
    logger.info("--- Phase 4/8: Fit imputer + scaler ---")
    imputer = SimpleImputer(strategy="median", copy=False)
    X_train = imputer.fit_transform(X_train)
    X_calib = imputer.transform(X_calib)
    scaler = StandardScaler().fit(X_train)
    X_train = scaler.transform(X_train)
    X_calib = scaler.transform(X_calib)

    # 5. K-Means on full benign train (anomaly model)
    logger.info("--- Phase 5/8: K-Means on full benign train ---")
    benign_idx = class_names.index("BENIGN")
    X_benign = X_train[y_multi_train == benign_idx]
    logger.info("[kmeans] Training on %d benign samples ...", len(X_benign))
    t0 = time.time()
    kmeans = MiniBatchKMeans(
        n_clusters=n_classes, random_state=RANDOM_STATE,
        n_init=10, batch_size=10_000, max_iter=300,
    )
    kmeans.fit(X_benign)
    logger.info("[kmeans] Done in %.1fs", time.time() - t0)
    del X_benign

    # 6. Balance + augment training set
    logger.info("--- Phase 6/8: Balance + noise-augment training set ---")
    X_bal, y_bal = balance_training_set(X_train, y_multi_train, class_names)
    del X_train, y_multi_train
    X_aug, y_aug = add_gaussian_noise(X_bal, y_bal)
    del X_bal, y_bal

    # 7. Train multi-class XGBoost (with rare-class boosted weights) and binary XGBoost
    logger.info("--- Phase 7/8: Train multi-class XGBoost (rare-class boosted) ---")
    weights_multi = custom_sample_weights(y_aug, class_names)
    xgb_multi = build_xgboost_multi(n_classes, tuned_xgb)
    t0 = time.time()
    xgb_multi.fit(
        X_aug, y_aug,
        sample_weight=weights_multi,
        eval_set=[(X_calib, y_multi_calib)],
        verbose=False,
    )
    fit_multi_secs = time.time() - t0

    y_pred_multi = xgb_multi.predict(X_calib)
    acc_multi = accuracy_score(y_multi_calib, y_pred_multi)
    f1m_multi = f1_score(y_multi_calib, y_pred_multi, average="macro", zero_division=0)
    f1w_multi = f1_score(y_multi_calib, y_pred_multi, average="weighted", zero_division=0)
    y_bin_t = (y_multi_calib != benign_idx).astype(int)
    y_bin_p = (y_pred_multi != benign_idx).astype(int)
    f1b_multi = f1_score(y_bin_t, y_bin_p, zero_division=0)
    logger.info(
        "[xgboost] calib slice  acc=%.4f  f1_macro=%.4f  f1_binary=%.4f  fit=%.1fs",
        acc_multi, f1m_multi, f1b_multi, fit_multi_secs,
    )
    multi_report = classification_report(
        y_multi_calib, y_pred_multi, target_names=class_names,
        output_dict=True, zero_division=0,
    )

    logger.info("--- Phase 7b/8: Train binary XGBoost ---")
    y_aug_binary = (y_aug != benign_idx).astype(np.int8)
    xgb_bin = build_xgboost_binary(tuned_xgb)
    t0 = time.time()
    xgb_bin.fit(
        X_aug, y_aug_binary,
        eval_set=[(X_calib, y_binary_calib)],
        verbose=False,
    )
    fit_bin_secs = time.time() - t0
    y_pred_bin = xgb_bin.predict(X_calib)
    acc_bin = accuracy_score(y_binary_calib, y_pred_bin)
    prec_b, rec_b, f1_b, _ = precision_recall_fscore_support(
        y_binary_calib, y_pred_bin, average="binary", zero_division=0,
    )
    logger.info(
        "[xgboost_binary] calib slice  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f  fit=%.1fs",
        acc_bin, prec_b, rec_b, f1_b, fit_bin_secs,
    )

    # 8. Save everything
    logger.info("--- Phase 8/8: Save artifacts ---")
    MODELS_C_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(xgb_multi, MODELS_C_DIR / "xgboost.joblib", compress=3)
    joblib.dump(xgb_bin, MODELS_C_DIR / "xgboost_binary.joblib", compress=3)
    joblib.dump(kmeans, MODELS_C_DIR / "kmeans.joblib", compress=3)
    joblib.dump(imputer, MODELS_C_DIR / "imputer.joblib", compress=3)
    joblib.dump(scaler, MODELS_C_DIR / "scaler.joblib", compress=3)

    (MODELS_C_DIR / "feature_names.json").write_text(json.dumps(feature_names, indent=2))
    (MODELS_C_DIR / "class_names.json").write_text(json.dumps(class_names, indent=2))
    (MODELS_C_DIR / "constant_cols.json").write_text(json.dumps(constant_cols, indent=2))

    metrics = {
        "calibration_slice_size": int(len(X_calib)),
        "xgboost_multi": {
            "accuracy": round(acc_multi, 6),
            "f1_macro": round(f1m_multi, 6),
            "f1_weighted": round(f1w_multi, 6),
            "f1_binary_collapsed": round(f1b_multi, 6),
            "training_seconds": round(fit_multi_secs, 2),
            "per_class": {
                cls: {k: round(v, 6) for k, v in multi_report[cls].items()}
                for cls in class_names if cls in multi_report
            },
        },
        "xgboost_binary": {
            "accuracy": round(acc_bin, 6),
            "precision": round(prec_b, 6),
            "recall": round(rec_b, 6),
            "f1": round(f1_b, 6),
            "training_seconds": round(fit_bin_secs, 2),
        },
    }
    (MODELS_C_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2))

    # Save the calibration slice (X already imputed + scaled) for tune_thresholds.py
    np.savez_compressed(
        MODELS_C_DIR / "calibration_holdout.npz",
        X=X_calib.astype(np.float32),
        y_multi=y_multi_calib.astype(np.int16),
        y_binary=y_binary_calib.astype(np.int8),
    )

    metadata = {
        "track": "C",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "runtime_seconds": round(time.time() - overall_start, 2),
        "dataset": {
            "source": "CICIDS2017 (full) + CIC-IDS2018 (all 10 days)",
            "sample_per_file_2018": SAMPLE_PER_FILE_2018,
            "tuning_slice_fraction": TUNING_SLICE_FRACTION,
        },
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
        "rare_class_boosts": RARE_CLASS_BOOSTS,
        "tuned_xgb_params": tuned_xgb or "defaults",
        "n_features": len(feature_names),
        "n_classes": n_classes,
        "class_names": class_names,
    }
    (MODELS_C_DIR / "training_metadata.json").write_text(json.dumps(metadata, indent=2))

    logger.info("=" * 76)
    logger.info("TRACK C COMPLETE  (%.1f min)", (time.time() - overall_start) / 60)
    logger.info("=" * 76)
    logger.info("XGBoost multi (calib slice):")
    logger.info("  acc=%.4f  f1_macro=%.4f  f1_binary=%.4f", acc_multi, f1m_multi, f1b_multi)
    logger.info("XGBoost binary (calib slice):")
    logger.info("  acc=%.4f  prec=%.4f  rec=%.4f  f1=%.4f", acc_bin, prec_b, rec_b, f1_b)
    logger.info("=" * 76)
    logger.info("Artifacts: %s", MODELS_C_DIR)
    logger.info("Next: python backend/app/ml/tune_thresholds.py")


if __name__ == "__main__":
    main()
