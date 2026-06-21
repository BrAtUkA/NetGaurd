# 003 — Pipeline v2 Rewrite (preprocess + train + evaluate)

**Date:** 2026-05-08  / 8:23 PM
**Phase:** ML Pipeline — refactor before first full run
**Files touched:**
  - `backend/app/ml/preprocess.py` (rewritten)
  - `backend/app/ml/train.py` (rewritten)
  - `backend/app/ml/evaluate.py` (new)
  - `setup/requirements.txt` (imbalanced-learn pinned to 0.14.1)

---

## Why a rewrite

Code review of the v1 preprocess + train scripts surfaced a set of issues
that — individually small, collectively meaningful — would have weakened
the ML viva story. The structure was sound; the methodology had gaps.

| Issue | Severity | Where it bit |
|---|---|---|
| Median fill before train/test split (light leakage) | low–medium | `preprocess.py` |
| Duplicate dedupe after numeric coercion (could mask NaN-fill artifacts) | low | `preprocess.py` |
| `LinearSVC` used while v1 proposal said RBF SVM — undocumented divergence | medium (viva risk) | `train.py` |
| No cross-validation, despite v2 plan §7.4 promising 5-fold stratified CV | medium | `train.py` |
| Multi-class only — v2 plan §7.2 listed two classification tasks | medium | `train.py` |
| K-Means trained on undersampled benign (200K) instead of full benign (~1.4M) | low–medium | `train.py` |
| No XGBoost early stopping → overfit risk on 380K rows | low | `train.py` |
| Decision tree at `max_depth=20` not actually interpretable | low (defeats stated purpose) | `train.py` |
| `dataset_info["train_samples_original"]` was the balanced count (mislabel) | low | `train.py` |
| No CIC-IDS2018 cross-year evaluation — 6.7 GB sitting unused | medium (lost depth) | absent |
| No persisted train/test split indices → not reproducible across sklearn versions | low | absent |

---

## What changed

### `preprocess.py` — split-leakage-safe API

Two API levels now exist:
- `prepare_cicids2017(data_dir)` — eager facade, fills NaN with global
  medians. Convenient for exploration, **not** used by training.
- `load_cicids2017_raw(data_dir)` — returns the cleaned DataFrame with NaNs
  preserved, plus the list of dropped constant columns. Training uses this.

Cleaning is split into stages that are leakage-free:
1. Strip column whitespace
2. Drop exact duplicate rows (raw, before numeric coercion)
3. Drop rows with missing Label
4. Coerce features to numeric (`errors='coerce'` → NaN)
5. Replace inf/-inf with NaN
6. Drop zero-variance columns (auto-detected on training, override-able for 2018)

NaN imputation is now done by `train.py` AFTER the train/test split, with
medians fitted on the train half only. The fitted `SimpleImputer` is saved
to disk so the live capture / 2018 evaluator can apply identical fill logic.

#### New: 2018 dataset support

- `CICIDS2018_TO_2017_COLUMNS` — column-name mapping (74 entries)
- `load_cicids2018(data_dir, sample_per_file=...)` — loads, drops 2018-only
  columns (Protocol, Timestamp), renames everything else to match 2017
- `prepare_cicids2018_for_eval(...)` — full eval-time path: aligns the 2018
  matrix to the trained 2017 feature contract, encodes labels into the same
  class index space (drops 2018 rows in classes 2017 didn't have, e.g.
  PortScan absent in 2018 main release)
- `LABEL_GROUP` extended to cover 2018 label strings (`DoS attacks-Hulk`,
  `FTP-BruteForce`, `Infilteration` (sic), etc.)

### `train.py` — split-leakage-safe + binary-gate + CV

New phase order:
1. Load + structural-clean (NaN preserved)
2. Encode labels, build feature matrix
3. **Stratified split (records indices for reproducibility)**
4. **Fit median imputer on TRAIN only**, transform both halves
5. Fit StandardScaler on full unbalanced imputed train
6. **Train K-Means on full benign train** (before undersampling) — this fixes
   the "K-Means describes the true normal manifold" claim from journal 002,
   which was undermined by training on the 200K undersampled subset.
   Switched to `MiniBatchKMeans` to keep training time bounded on the full
   ~1.4M benign rows.
7. Balance training set (RandomUnderSampler + SMOTE — unchanged)
8. **Train multi-class models** (now 7 — adds a `decision_tree_shallow`
   companion at `max_depth=6` that's actually interpretable for the
   feature-importance deliverable)
9. **Train binary gate models** — dedicated binary RF + binary XGBoost
10. **5-fold stratified CV** on RF + XGBoost (multi-class) for confidence
    intervals — chosen models only because KNN/SVM CV at this dataset scale
    is prohibitive
11. Save everything

#### Hybrid binary/multi-class strategy

All 6 algorithms train multi-class — preserves the v2 plan's comparative
ML story. Binary metrics for those 6 are derived by collapsing the
multi-class output (`y_pred != benign_idx`).

Additionally, RF and XGBoost are trained as **dedicated binary classifiers**.
The live dashboard runs the binary gate first; positive detections trigger
the multi-class category prediction. This mirrors how production IDS
pipelines stage cheap-then-expensive classification, and it's what the
operational deployment story will use.

#### Other fixes
- `class_weight='balanced'` added to LR / DT / RF / SVM (additional safety
  net beyond SMOTE+undersample)
- `early_stopping_rounds=20` + eval_set wired into XGBoost
- KNN switched to `algorithm='ball_tree'` (better than brute force for 70-d)
- Per-flow inference latency now logged and saved (dashboard cares about it)
- `split_indices.npz` saved for full reproducibility across sklearn versions
- `constant_cols.json` saved so the 2018 evaluator can drop the same columns

### `evaluate.py` (new) — cross-year evaluation

Loads every saved artifact, applies the 2017-trained imputer + scaler to
2018 (aligned via the rename map), evaluates every multi-class and binary
model, and writes `metrics_cicids2018.json`.

Why this matters: train/test on a single dataset measures interpolation.
Train-on-2017, evaluate-on-2018 measures **distribution-shift robustness** —
the property that actually predicts whether the model is useful in a real
deployment. This is the single highest-leverage piece of evidence that the
detector hasn't just memorised CICIDS2017's quirks.

By default loads 100K rows from each of the 10 daily 2018 CSVs (~1M total,
class-balanced enough for stable metrics). `SAMPLE_PER_FILE = None` to load
everything.

---

## Outputs (after `train.py` runs)

```
backend/app/ml/models/
├── decision_tree.joblib
├── decision_tree_shallow.joblib       (new — interpretability companion)
├── knn.joblib
├── logistic_regression.joblib
├── random_forest.joblib
├── svm.joblib
├── xgboost.joblib
├── random_forest_binary.joblib        (new — binary gate)
├── xgboost_binary.joblib               (new — binary gate)
├── kmeans.joblib                      (now MiniBatch, trained on full benign)
├── imputer.joblib                     (new — train medians)
├── scaler.joblib
├── feature_names.json
├── class_names.json
├── constant_cols.json                 (new — 2018 evaluator uses this)
├── metrics.json                       (multi-class on 2017 test)
├── metrics_binary.json                (new — binary gate on 2017 test)
├── cv_metrics.json                    (new — 5-fold CV on RF + XGBoost)
├── split_indices.npz                  (new — reproducibility)
└── training_metadata.json
```

After `evaluate.py` runs:
```
└── metrics_cicids2018.json            (cross-year generalisation)
```

---

## Open viva-defense narratives, now buttressed

| Examiner question | Defense |
|---|---|
| "Why LinearSVC instead of RBF as in your proposal?" | RBF on 380K × 70 features is intractable; LinearSVC + Platt scaling gives a calibrated linear-margin classifier in minutes. Documented divergence. |
| "How do you know the model isn't overfitting CICIDS2017?" | Cross-year evaluation on CIC-IDS2018 reports exactly that. Plus 5-fold CV on RF + XGBoost. |
| "How do you justify your binary IDS claim?" | Dedicated binary gate models with their own metrics; not just a collapsed multi-class. |
| "What if a flow doesn't match any known attack pattern?" | K-Means anomaly distance fitted on the full benign training manifold — flags novel patterns even when supervised models say BENIGN. |
| "How is your preprocessing leakage-safe?" | Median imputation fitted on TRAIN ONLY; constant columns auto-dropped on train and applied to 2018 evaluation; train/test split indices saved for reproducibility. |

---

## Next step

Run the new training pipeline end-to-end. Expected wall-clock: ~25–45
minutes on the host machine (RTX 4070, i7-14700K, 32 GB DDR5). Then run the
2018 evaluator (~5–10 min). Both produce the JSON metric files that the
ADB `model_runs` collection and the dashboard's model comparison panel
will read at startup.

If this run produces solid numbers, the next implementation block is the
**NFStream → CICFlowMeter feature mapping**, which is the load-bearing risk
for live capture and should be sanity-checked empirically before any
capture / API / dashboard work begins.
