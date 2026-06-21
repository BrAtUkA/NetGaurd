# 002 — ML Training Pipeline

**Date:** 2026-05-08  
**Time:** 7:58 PM  
**Phase:** ML Pipeline — Step 2 of 3  
**File created:** `backend/app/ml/train.py`  
**Status at time of writing:** Training currently running in background (started ~7:34 PM)

---

## What Was Done

Built the full supervised + unsupervised training pipeline. It loads from `preprocess.py` (Step 1), balances the training set, fits a scaler, trains 6 supervised classifiers and 1 K-Means model, evaluates all of them on a held-out test set, then saves every artifact the inference layer will need at startup.

---

## Pipeline Phases (in execution order)

### Phase 1 — Load & Preprocess
Calls `prepare_cicids2017()` from `preprocess.py`. All 8 CSVs loaded, cleaned, and label-encoded. Output: `(X, y_binary, y_multi, class_names, feature_names)`.

### Phase 2 — Stratified Train/Test Split (80/20)
Used `sklearn.model_selection.train_test_split` with `stratify=y_multi`. Stratification ensures all 8 classes (including Infiltration with only 36 samples) are proportionally represented in both halves.

**Why this ordering matters:** The test set is fixed from this point forward and never touched again until final evaluation. No balancing, no scaling fitted on it — keeps evaluation honest.

### Phase 3 — Fit StandardScaler
StandardScaler fitted on the **original unbalanced training split** — not on the balanced version. This was a deliberate decision: the scaler statistics (mean, std per feature) should reflect the true traffic distribution, which is ~83% benign. Scaling derived from a SMOTE-augmented set would be distorted by synthetic samples.

### Phase 4 — Class Balancing (two-phase)

The raw training set has severe imbalance:
- BENIGN: ~1.7M
- Infiltration: ~29 samples

**Phase 4a — RandomUnderSampler**
- BENIGN: capped at 200,000 (down from ~1.7M)
- DoS, DDoS, PortScan: capped at 30,000 each
- Small minorities left untouched

**Phase 4b — SMOTE (Synthetic Minority Oversampling)**
- Minorities below 5,000 samples are oversampled to 5,000
- Infiltration (only ~29 train samples): limited to 1,000 to avoid extreme synthetic noise from such a tiny base
- `k_neighbors` dynamically clamped to `min(5, smallest_minority_count - 1)` to handle tiny classes without error
- SMOTE applied after undersampling, and only to the training set — never the test set

Final balanced training set: approximately 280–380K samples with reasonable class representation.

### Phase 5 — Model Training

#### Supervised (6 models)

| Model | Key config | Notes |
|---|---|---|
| Logistic Regression | `max_iter=2000`, `solver=lbfgs`, `C=1.0` | Baseline linear model; fast to train |
| Decision Tree | `max_depth=20` | Interpretable; good for showing feature importance in report |
| Random Forest | `n_estimators=100`, `n_jobs=-1` | Strong ensemble baseline |
| KNN | `k=5`, `n_jobs=-1` | Lazy learner — instant train, slower inference; included for academic completeness |
| SVM | `LinearSVC` wrapped in `CalibratedClassifierCV(cv=3)` | Wrapping gives `predict_proba()` via Platt scaling, keeping the inference API uniform |
| XGBoost | `n_estimators=300`, `device=cuda`, `tree_method=hist` | GPU-accelerated; expected to be the best performer |

All models produce `predict()` and `predict_proba()` via a consistent sklearn interface. The inference layer calls these without needing to know which model is active — the active model is selected by a config value at startup.

#### Unsupervised (K-Means)
Trained on **benign flows only** from the training set. Number of clusters = number of classes (8).

**Purpose:** anomaly detection for novel/zero-day attacks not in the training data. At inference time, the distance from a live flow to its nearest centroid is computed — a high distance signals that the flow is unlike any known benign pattern, even if the supervised classifier returns BENIGN. This is the secondary detection signal shown on the dashboard.

### Phase 6 — Save Artifacts

Everything saved to `backend/app/ml/models/`:

| File | Used by |
|---|---|
| `logistic_regression.joblib` | Inference layer (active model selection) |
| `decision_tree.joblib` | Inference layer |
| `random_forest.joblib` | Inference layer |
| `knn.joblib` | Inference layer |
| `svm.joblib` | Inference layer |
| `xgboost.joblib` | Inference layer |
| `kmeans.joblib` | Inference layer (anomaly score) |
| `scaler.joblib` | Inference layer (must apply before any predict call) |
| `feature_names.json` | Inference layer (validates live feature vector column order) |
| `class_names.json` | Inference layer (maps integer output → label string → MongoDB/dashboard) |
| `metrics.json` | MongoDB `model_runs` collection + dashboard model comparison table |
| `training_metadata.json` | MongoDB `model_runs` collection (provenance, dataset info, balancing params) |

---

## Decisions Made

**Why not train on the full 2.5M balanced set?**  
SVM and KNN don't scale to millions of training samples in acceptable time. Capping at ~380K keeps total training time under 30 minutes while maintaining diversity. XGBoost and Random Forest would handle 2.5M fine, but consistency across all 6 models is more useful academically.

**Why CalibratedClassifierCV around LinearSVC?**  
LinearSVC is a strong linear classifier but doesn't natively output probabilities. CalibratedClassifierCV adds Platt scaling so it gains `predict_proba()`. The inference layer uses probability scores to assign a confidence value to each detection — shown on the dashboard and stored in MongoDB.

**Why K-Means on benign only?**  
Training K-Means on all classes (including attack) would build centroids that represent attack clusters too — then you'd need to identify which centroids are attack vs benign, which is circular. Benign-only K-Means cleanly defines the "normal" manifold. Distance from that manifold = anomaly score.

**Why save `feature_names.json` explicitly?**  
The NFStream live capture layer (Step 4 of the overall plan) extracts flow statistics with its own field names, which differ from CICFlowMeter's column names. `feature_names.json` is the authoritative list that the feature mapping function will align against — same 70 names, same order as columns in `X`.

---

## Compatibility Issue Resolved

**Problem:** `imbalanced-learn 0.13.0` was incompatible with `scikit-learn 1.8.0`. Import failed with:
```
ImportError: cannot import name '_is_pandas_df' from 'sklearn.utils.validation'
```
scikit-learn 1.8 removed an internal function that imblearn 0.13 relied on.

**Fix:** Upgraded `imbalanced-learn` from 0.13.0 → 0.14.1 via pip. Confirmed import working after upgrade.

---

## Evaluation Strategy

Models are evaluated on the **unbalanced** test set (real-world distribution: ~83% BENIGN). Three metrics reported:

| Metric | What it measures |
|---|---|
| Accuracy | Overall correctness — inflated on imbalanced data, included for completeness |
| F1 macro | Average F1 across all 8 classes equally weighted — penalises missing rare classes like Infiltration |
| F1 binary | F1 for attack vs benign detection — the primary operational metric for a real IDS |

Per-class precision/recall/F1 also saved to `metrics.json` for the dashboard model comparison table and ADB `model_runs` collection.

---

## Next Step

**Step 3: evaluate.py** (or integrate into train.py)  
- Cross-dataset evaluation against CIC-IDS2018 to demonstrate generalization  
- Generate confusion matrices  
- MITRE ATT&CK mapping table  
- All results fed into `metrics.json` and MongoDB

---

## Results
*(To be filled in after training completes — currently running)*
