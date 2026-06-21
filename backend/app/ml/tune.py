"""
NetGuard — Optuna hyperparameter tuning for the operational models.

Tunes RandomForest and XGBoost on a stratified subsample of the **combined
2017+2018 training corpus** (Track B). Best parameters are saved to
``models_b/best_params.json`` for ``train_combined.py`` to consume.

Why subsample for tuning, train on full data later:
    Each Optuna trial fits the model on each CV fold; with 50 trials × 3
    folds = 150 fits per model. Running on the full 4M-row corpus would
    take many hours per model. A stratified 200K-row subsample preserves
    every class proportionally and gives Optuna enough signal to identify
    good hyperparameters within ~30 min total.

Final training in ``train_combined.py`` uses the full corpus with the
tuned parameters — no quality loss.

    Usage:
        python backend/app/ml/tune.py
"""

import json
import logging
import sys
import time
from pathlib import Path

import numpy as np
import optuna
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import StandardScaler

# UTF-8 stdout/stderr — see train.py
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))
from app.ml.preprocess import (  # noqa: E402
    encode_labels,
    get_feature_matrix,
    load_combined_corpus_raw,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

# Quiet Optuna's own logging — we have our own progress prints
optuna.logging.set_verbosity(optuna.logging.WARNING)

MODELS_B_DIR = Path(__file__).parent / "models_b"
DATA_DIR_2017 = _BACKEND_DIR / "data" / "cicids2017"
DATA_DIR_2018 = _BACKEND_DIR / "data" / "cicids2018"
RANDOM_STATE = 42

TUNE_SUBSAMPLE = 200_000   # stratified subsample size for Optuna trials
N_TRIALS = 50              # per model
CV_FOLDS_TUNE = 3          # inside each trial


def load_tuning_data() -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Load the combined corpus, prep features, return a tuning subsample."""
    logger.info("Loading combined corpus (2017 + 2018 train days) ...")
    df, _ = load_combined_corpus_raw(
        DATA_DIR_2017, DATA_DIR_2018,
        sample_per_file_2018=200_000,
    )
    _y_binary, y_multi, class_names, df = encode_labels(df)
    X, _feature_names = get_feature_matrix(df)
    logger.info(
        "Combined corpus prepared: %d samples, %d features, %d classes",
        X.shape[0], X.shape[1], len(class_names),
    )

    # Quick imputation (median, in-place — reusable since this is just for tuning)
    imp = SimpleImputer(strategy="median", copy=False)
    X = imp.fit_transform(X)

    # Quick scaling (StandardScaler — reusable since this is just for tuning)
    sc = StandardScaler()
    X = sc.fit_transform(X)

    # Stratified subsample for tuning
    if len(X) > TUNE_SUBSAMPLE:
        idx, _ = train_test_split(
            np.arange(len(X)),
            train_size=TUNE_SUBSAMPLE,
            random_state=RANDOM_STATE,
            stratify=y_multi,
        )
        X, y_multi = X[idx], y_multi[idx]
        logger.info("Subsampled to %d rows for Optuna trials", len(X))

    return X, y_multi, class_names


def cv_score_macro_f1(model, X: np.ndarray, y: np.ndarray) -> float:
    """3-fold stratified CV, return mean macro-F1."""
    skf = StratifiedKFold(n_splits=CV_FOLDS_TUNE, shuffle=True, random_state=RANDOM_STATE)
    scores = []
    for tr, va in skf.split(X, y):
        model.fit(X[tr], y[tr])
        pred = model.predict(X[va])
        scores.append(f1_score(y[va], pred, average="macro", zero_division=0))
    return float(np.mean(scores))


def objective_rf(trial: optuna.Trial, X: np.ndarray, y: np.ndarray) -> float:
    params = {
        "n_estimators": trial.suggest_int("n_estimators", 50, 300, step=25),
        "max_depth": trial.suggest_int("max_depth", 8, 30),
        "min_samples_split": trial.suggest_int("min_samples_split", 2, 20),
        "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 10),
        "max_features": trial.suggest_categorical("max_features", ["sqrt", "log2", None]),
        "class_weight": "balanced",
        "n_jobs": -1,
        "random_state": RANDOM_STATE,
    }
    model = RandomForestClassifier(**params)
    return cv_score_macro_f1(model, X, y)


def objective_xgb(trial: optuna.Trial, X: np.ndarray, y: np.ndarray, n_classes: int) -> float:
    params = {
        "n_estimators": trial.suggest_int("n_estimators", 100, 500, step=50),
        "max_depth": trial.suggest_int("max_depth", 4, 14),
        "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
        "subsample": trial.suggest_float("subsample", 0.5, 1.0),
        "colsample_bytree": trial.suggest_float("colsample_bytree", 0.5, 1.0),
        "min_child_weight": trial.suggest_int("min_child_weight", 1, 10),
        "gamma": trial.suggest_float("gamma", 0.0, 5.0),
        "reg_alpha": trial.suggest_float("reg_alpha", 0.0, 5.0),
        "reg_lambda": trial.suggest_float("reg_lambda", 0.0, 5.0),
        "objective": "multi:softprob",
        "num_class": n_classes,
        "device": "cuda",
        "tree_method": "hist",
        "eval_metric": "mlogloss",
        "random_state": RANDOM_STATE,
        "verbosity": 0,
    }
    model = xgb.XGBClassifier(**params)
    return cv_score_macro_f1(model, X, y)


def run_study(name: str, objective_fn, n_trials: int) -> dict:
    sampler = optuna.samplers.TPESampler(seed=RANDOM_STATE, n_startup_trials=10)
    study = optuna.create_study(direction="maximize", sampler=sampler, study_name=name)

    t0 = time.time()
    last_log = [0.0]

    def cb(study_, trial):
        # Log every trial (cheap — Optuna trials are themselves expensive)
        elapsed = time.time() - t0
        logger.info(
            "[%s] trial %3d/%d  f1_macro=%.4f  best=%.4f  (%.1fs total)",
            name, trial.number + 1, n_trials, trial.value or 0.0,
            study_.best_value, elapsed,
        )
        last_log[0] = elapsed

    study.optimize(objective_fn, n_trials=n_trials, callbacks=[cb], show_progress_bar=False)

    logger.info(
        "[%s] DONE: best f1_macro=%.4f  (%.1f min total)",
        name, study.best_value, (time.time() - t0) / 60,
    )
    logger.info("[%s] best params: %s", name, study.best_params)
    return {
        "best_value": float(study.best_value),
        "best_params": study.best_params,
        "n_trials": n_trials,
        "n_completed": len([t for t in study.trials if t.state == optuna.trial.TrialState.COMPLETE]),
        "tune_subsample": TUNE_SUBSAMPLE,
        "cv_folds": CV_FOLDS_TUNE,
    }


def main():
    overall_start = time.time()
    logger.info("=" * 64)
    logger.info("NetGuard - Optuna Hyperparameter Tuning")
    logger.info("=" * 64)

    X, y, class_names = load_tuning_data()
    n_classes = len(class_names)

    logger.info("--- Phase 1/2: Tuning RandomForest (%d trials) ---", N_TRIALS)
    rf_result = run_study(
        "random_forest",
        lambda t: objective_rf(t, X, y),
        N_TRIALS,
    )

    logger.info("--- Phase 2/2: Tuning XGBoost (%d trials) ---", N_TRIALS)
    xgb_result = run_study(
        "xgboost",
        lambda t: objective_xgb(t, X, y, n_classes),
        N_TRIALS,
    )

    MODELS_B_DIR.mkdir(parents=True, exist_ok=True)
    out = {
        "random_forest": rf_result,
        "xgboost": xgb_result,
        "n_classes": n_classes,
        "class_names": class_names,
    }
    out_path = MODELS_B_DIR / "best_params.json"
    out_path.write_text(json.dumps(out, indent=2))
    logger.info("Saved best params -> %s", out_path)

    elapsed = time.time() - overall_start
    logger.info("=" * 64)
    logger.info("TUNING COMPLETE  (%.1f min total)", elapsed / 60)
    logger.info("  RF  best f1_macro=%.4f", rf_result["best_value"])
    logger.info("  XGB best f1_macro=%.4f", xgb_result["best_value"])
    logger.info("=" * 64)
    logger.info("Next: python backend/app/ml/train_combined.py")


if __name__ == "__main__":
    main()
