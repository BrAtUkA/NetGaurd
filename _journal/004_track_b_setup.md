# 004 — Track B Setup (combined corpus + Optuna + augmentation)

**Date:** 2026-05-08 / 22:03 PM
**Phase:** ML Pipeline — production-track scaffolding complete, ready to run tomorrow
**Files added/changed:**
  - `backend/app/ml/preprocess.py` (extended — combined corpus + holdout helpers)
  - `backend/app/ml/tune.py` (NEW — Optuna hyperparameter search)
  - `backend/app/ml/train_combined.py` (NEW — Track B training)
  - `backend/app/ml/evaluate.py` (extended — `--track`, `--holdout` flags)
  - `setup/requirements.txt` (added optuna==4.8.0)

---

## Context — what happened tonight

1. Track A (CICIDS2017-only) trained successfully end-to-end. **14.6 min total.**
   - In-distribution test results were excellent: XGBoost f1_macro=0.9480, CV
     std under 0.001, binary gate recall 0.9997.
2. Cross-year evaluation on CIC-IDS2018 produced the dramatic finding:
   **97% recall collapse** on out-of-distribution data despite 99.97% recall
   on the 2017 test set. Precision held at 80–86% — the model has memorised
   2017 attack-feature signatures and silently misses attacks that fall just
   outside those decision boundaries.
3. We decided to keep Track A as the rigour-of-research baseline and add a
   Track B (production / live-demo) trained on the broader 2017+2018 corpus
   with three robustness levers: tuned hyperparameters, Gaussian noise
   augmentation, and a temporal-split holdout for honest generalisation
   measurement.

Track A artifacts remain untouched in `backend/app/ml/models/`. Track B will
write to `backend/app/ml/models_b/`. Both tracks are evaluated by the same
`evaluate.py` (with `--track` flag).

---

## Why CIC-DDoS2019 was dropped from the plan

User authorised a CIC-DDoS2019 download for true cross-source generalisation
testing. The most popular Kaggle "DDoS2019" dataset
(`aymenabb/ddos-evaluation-dataset-cic-ddos2019`) is **mislabelled** — it is
in fact the CICIDS2017 DDoS day file republished under the wrong name (same
filename, same row count, same schema as our 2017 Friday-DDoS file).

Decision: replace the external-dataset approach with a **temporal split
within 2018**:
- Train Track B on 2017 (full) + 2018 days `02-14, 02-15, 02-16, 02-20, 02-21,
  02-22, 02-23` (7 days)
- Hold out 2018 days `02-28, 03-01, 03-02` (3 days the model has *never seen*)

This is arguably more rigorous: same source as the training data but a
different time slice, which captures attack-tooling and network-condition
drift while ruling out schema mismatch as a confound. If we want true
external validation later, the proper UNB CIC-DDoS2019 (~30 GB) is still an
option.

---

## What's set up and ready to run

### preprocess.py additions
- `CICIDS2018_TRAIN_DAYS` / `CICIDS2018_HOLDOUT_DAYS` constants (the temporal split)
- `load_cicids2018_filtered(data_dir, day_filter, sample_per_file=...)` —
  loads only the CSVs whose names match the day filter, applies the same
  rename/drop logic as the full loader
- `load_combined_corpus_raw(...)` — loads 2017 in full + 2018 train days,
  intersects feature columns, runs structural cleaning, returns the cleaned
  DataFrame plus dropped constant columns
- `prepare_holdout_2018(...)` — loads only the holdout 2018 days, aligns
  them to the trained 2017 feature contract, returns `(X, y_binary, y_multi,
  present_classes)` ready for evaluation

### tune.py — Optuna hyperparameter search
- 50 trials × 3-fold CV, on a 200K stratified subsample of the combined
  corpus (kept small for trial speed; final training in `train_combined.py`
  uses the full corpus)
- Tunes RandomForest: `n_estimators`, `max_depth`, `min_samples_split`,
  `min_samples_leaf`, `max_features`
- Tunes XGBoost: `n_estimators`, `max_depth`, `learning_rate`, `subsample`,
  `colsample_bytree`, `min_child_weight`, `gamma`, `reg_alpha`, `reg_lambda`
- TPESampler with 10 startup trials. Optimises macro F1.
- Output: `backend/app/ml/models_b/best_params.json`
- Expected wall-clock: ~30 min on RTX 4070 + 14700K

### train_combined.py — Track B training
Mirrors Track A's `train.py` structure with the following deltas:
- Loads combined 2017+2018 train-day corpus (cap 200K rows per 2018 day
  before dedupe)
- Uses tuned RF/XGBoost hyperparameters from `best_params.json` if present,
  falls back to defaults otherwise
- **Gaussian-noise augmentation** after balancing: each training row
  appears once original + once with `0.05 × per-feature std` noise added,
  doubling the training set. Forces models to learn smoother decision
  boundaries that don't depend on exact CICFlowMeter feature values — the
  primary lever against the lab-vs-live drift problem.
- Larger balancing caps (BENIGN=300K, attacks=50K) since the corpus has
  ~1.6× more rows
- After training, automatically evaluates on the 2018 holdout days and
  saves results to `metrics_holdout_2018.json` alongside the standard
  metrics — saves a step.
- Saves to `backend/app/ml/models_b/`. Track A artifacts in `models/` are
  not touched.

### evaluate.py — flag-driven track + slice selection
New CLI flags:
- `--track b` — load models from `models_b/` instead of `models/`
- `--holdout` — evaluate against 2018 holdout days only (instead of full
  2018 sample). Lets us run Track A and Track B on the *same* held-out
  slice for an apples-to-apples comparison.

Output filenames now encode the slice:
- `metrics_cicids2018.json` — full 2018 sample
- `metrics_cicids2018_holdout.json` — holdout days only

---

## Resume-tomorrow run plan

From the project root:

```powershell
# 1. Optuna tuning (~30 min). Produces models_b/best_params.json.
python backend/app/ml/tune.py

# 2. Track B training — uses tuned params + augmentation. (~30-45 min,
#    includes its own held-out 2018 eval at the end.)
python backend/app/ml/train_combined.py

# 3. Apples-to-apples comparison: evaluate Track A on the same holdout
#    days Track B held out. (~2 min; 2018 holdout is small.)
python backend/app/ml/evaluate.py --holdout

# 4. (Optional) Re-evaluate Track B on the full 2018 sample for the
#    "trained on a subset, generalises across the rest" story.
python backend/app/ml/evaluate.py --track b
```

After step 4, the four metric files will be:

| File | What it measures |
|---|---|
| `models/metrics.json` | Track A in-distribution (2017 test split) |
| `models/metrics_cicids2018.json` | Track A on full 2018 (cross-year drift story) |
| `models/metrics_cicids2018_holdout.json` | Track A on the same days Track B held out — direct comparison baseline |
| `models_b/metrics.json` | Track B in-distribution (mixed 2017+2018 test split) |
| `models_b/metrics_holdout_2018.json` | Track B on its held-out 2018 days (production generalisation) |
| `models_b/metrics_cicids2018.json` | Track B on full 2018 (broader generalisation) |

The viva-defense narrative comparison will then be:

| Metric | Track A (2017 only) | Track B (combined + augmentation + tuned) |
|---|---|---|
| 2017 in-distribution f1_macro | already known: 0.9480 | (run tomorrow) |
| Holdout 2018 binary recall | (run tomorrow, expected ~0.04–0.10) | (run tomorrow, expected ~0.30–0.70) |
| Improvement attributable to | (baseline) | broader corpus, tuned params, noise aug |

---

## Notes for tomorrow

- If Optuna trials are slower than ~15s each on average, the GPU may not
  be picking up XGBoost's `device="cuda"`. Check with `nvidia-smi` while
  running. CPU fallback is fine but multiplies tuning time ~3-5×.
- If combined-corpus loading fails on memory, drop `SAMPLE_PER_FILE_2018`
  in `train_combined.py` from 200K to 100K. With 32 GB RAM this should be
  comfortable, but the 2018 Feb-20 file is 4 GB on its own.
- The `evaluate.py --holdout` Track A run is the single most strategically
  valuable step — it provides the apples-to-apples comparison that anchors
  the whole improvement narrative. Don't skip it.

---

## Open questions deferred

- Should the dashboard run Track A or Track B at inference time? Default to
  Track B once it's trained; expose a toggle in the UI as a viva talking
  point ("baseline vs production").
- Should the K-Means anomaly score use Track A or Track B's centroids? They
  may differ meaningfully — Track A's K-Means saw 2017 benign only,
  Track B's saw 2017+2018 benign. The Track B centroids are probably the
  right ones for live deployment.
- NFStream feature coverage check — still the load-bearing risk for live
  capture. Should be the next workstream after Track B is trained.

---

*Ready to resume tomorrow with one command per step. Track A artifacts are
preserved as the baseline; Track B will be the production track.*
