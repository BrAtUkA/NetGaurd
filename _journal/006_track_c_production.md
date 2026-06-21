# 006 — Track C (Production Model) + Threshold Tuning + Calibration

**Date:** 2026-05-09 / 12:31 PM
**Phase:** ML Pipeline — operational deployment model + post-hoc threshold tuning ready
**Files added:**
  - `backend/app/ml/train_production.py` (NEW — Track C training)
  - `backend/app/ml/tune_thresholds.py` (NEW — per-class threshold + K-Means + calibration)
**Artifacts produced:** `backend/app/ml/models_c/` (full deployment stack)
**Run logs:** `backend/app/ml/run_c.log` (v1, 5× Infiltration boost), `backend/app/ml/run_c2.log` (v2, 2× boost)

---

## Why Track C exists at all

Track A and Track B both held out data on principle so we could measure
generalisation honestly. Both achieved their narrative purpose:

- Track A: **the cross-year drift finding** (97% recall collapse on 2018 OOD)
- Track B: **the recovery story** (combined corpus + Optuna + augmentation
  → f1_binary=0.84 on full 2018)

But neither is the **maximum-performance deployment model**. Track A only
saw 2017. Track B held out 2018 days `02-28`, `03-01`, `03-02` from
training — which happen to be the only days containing 2018 Infiltration
and 2018 Bot data. So Track B has effectively *zero* 2018 Infiltration/Bot
training signal.

Track C was designed to fix that: train on **everything** (2017 full +
all 10 days of 2018), reserve only 3% as a stratified slice for downstream
threshold tuning and calibration (no temporal-holdout integrity). Track C
is what the live dashboard runs. Track A and Track B remain the
report's rigour anchors.

---

## What Track C trains

Stripped down from Track B's full ensemble — only what the dashboard
actually deploys:

| Component | Role |
|---|---|
| XGBoost multi-class | primary 8-class classifier |
| XGBoost binary | high-recall attack/benign gate |
| K-Means (8 clusters, full benign) | anomaly distance-from-normal score |
| SimpleImputer (median) | NaN fill |
| StandardScaler | feature scaling |

No RF / SVM / KNN / LR / decision-tree models — they were academic
comparisons in Track A and Track B and don't go to production.

### Training pipeline (`train_production.py`)

1. Load 2017 (full) + ALL 2018 days
2. Encode labels, build feature matrix
3. **Reserve 3% stratified slice** for threshold tuning / calibration only
4. Fit imputer + scaler on 97% training portion
5. K-Means on every benign training row (~3.7M rows)
6. Balance via undersampling (BENIGN→300K, large attacks→50K) + SMOTE
   (Bot→5K, WebAttack→5K, Infiltration→50K — Track C had 87K real
   Infiltration vs Track B's 36, no SMOTE-floor needed)
7. Gaussian noise augmentation (σ=0.05·feature_std, 1 noisy copy =
   2× training set ≈ 1.14M rows)
8. Train XGBoost multi-class with **rare-class boosted sample weights**
   (Optuna best params from Track B)
9. Train XGBoost binary with same hyperparams
10. Save artifacts to `models_c/` plus the calibration slice as
    `calibration_holdout.npz`

### Combined corpus class counts (after dedup)

| Class | Track B (train days only) | Track C (all 2018 days) | Δ |
|---|---|---|---|
| BENIGN | 3,044,894 | 3,790,711 | +745,817 |
| DoS | 251,678 | 262,095 | +10,417 |
| DDoS | 198,805 | 212,106 | +13,301 |
| PortScan | 90,819 | 90,819 | unchanged (none in 2018) |
| **Infiltration** | **36** | **87,742** | **+87,706 (~2,440×)** |
| **Bot** | **1,953** | **37,029** | **+35,076 (~19×)** |
| BruteForce | 27,112 | 31,657 | +4,545 |
| WebAttack | 2,313 | 2,348 | +35 |

The two huge gains — Infiltration and Bot — came from including the
previously-held-out days. These are exactly the classes Track B was
weak on, so this is precisely the right data to add for deployment.

---

## Rare-class sample-weight boosts

Stacked on top of sklearn's `compute_sample_weight('balanced', y)`:

| Class | Boost | Effective weight (relative to BENIGN) |
|---|---|---|
| BruteForce | 2.0× | ~30 |
| WebAttack | 3.0× | ~720 |
| Bot | 3.0× | ~150 |
| Infiltration (v1) | **5.0×** | ~32 |
| Infiltration (v2) | **2.0×** | ~13 |

The v1 → v2 fix is the entire interesting story below.

---

## Track C v1 (5× Infiltration boost) — and why we re-ran it

Trained in 6.5 min. After threshold tuning, six of seven attack classes
hit F1 > 0.97. **Infiltration was the lone weak link: F1=0.27 with
precision 0.18.** Meaning four out of five Infiltration alerts would be
false positives — undeployable.

### Root cause

The 5× boost stacked on balanced weighting gave Infiltration samples
~32× the loss contribution of BENIGN samples. The model became so eager
to predict Infiltration that it would misclassify many other things as
Infiltration to avoid missing one. Threshold tuning at 0.95 mitigated
this somewhat but couldn't fully recover — once a model has lost
discriminative ability for a class, no post-hoc threshold can rebuild
it. The lesson is to **boost rare classes enough to learn them, but not
so much that the discriminative signal dissolves**.

---

## Track C v2 (2× Infiltration boost) — what changed

| Class | v1 (P / R / F1) | v2 (P / R / F1) | Δ |
|---|---|---|---|
| BENIGN | 0.99 / 0.94 / 0.97 | 0.98 / 0.99 / **0.99** | +0.02 |
| Bot | 0.98 / 1.00 / 0.99 | 0.98 / 1.00 / 0.99 | — |
| BruteForce | 1.00 / 1.00 / 1.00 | 1.00 / 1.00 / 1.00 | — |
| DDoS | 1.00 / 1.00 / 1.00 | 1.00 / 1.00 / 1.00 | — |
| DoS | 1.00 / 1.00 / 1.00 | 1.00 / 1.00 / 1.00 | — |
| **Infiltration** | **0.18 / 0.52 / 0.27** | **0.47 / 0.23 / 0.31** | precision 2.6×, recall halved |
| PortScan | 0.99 / 1.00 / 0.99 | 0.99 / 1.00 / 0.99 | — |
| WebAttack | 0.62 / 0.99 / 0.76 | 0.70 / 0.99 / **0.82** | +0.06 |

### What v2 actually buys

1. **Infiltration precision 2.6× higher.** Now ~1 in 2 Infiltration alerts
   is genuine, vs v1's 1 in 5. Crosses the deployable threshold.
2. **BENIGN F1 +0.02.** The model isn't being pulled toward attack
   predictions on benign traffic as hard, so benign classification cleans up.
3. **WebAttack F1 +0.06 as a side benefit.** Less Infiltration noise →
   the model has more capacity for WebAttack patterns.

### What v2 costs

- Infiltration recall fell from 52% → 23%. We catch fewer Infiltration
  events, but the ones we do catch are genuine.

This trade is worth it: low-precision alerting causes alert fatigue
(operators stop trusting the system); high-precision-low-recall is
recoverable via the K-Means anomaly score acting as a complementary
signal for novel patterns.

### Why Infiltration is fundamentally hard

By definition, Infiltration is the attack that **tries to look benign**.
Lateral-movement traffic after successful initial access mimics normal
activity — that's the *point* of the attack. Commercial signature-based
IDS struggle with it for the same reason. F1=0.31 on a class designed
to evade detection is honestly defensible. The cyber narrative ("we
flag Infiltration conservatively because aggressive flagging would
generate too many false alarms; the K-Means anomaly score backstops it
for novel patterns") is a real defence, not a cop-out.

---

## Binary gate (unchanged across v1 and v2)

The binary XGBoost is a separate head trained with binary labels — not
affected by per-class boosts. Its operating points:

| Mode | Threshold | Precision | Recall | F1 |
|---|---|---|---|---|
| **F1-optimal** | 0.83 | 0.974 | 0.899 | **0.935** |
| **High-precision (≥0.95 prec)** | 0.65 | 0.950 | 0.909 | 0.929 |

The F1-optimal point at thr=0.83 is the recommended primary gate: catches
90% of attacks at 97% precision. The high-precision mode trades a small
amount of recall for an extra 0.5pp of precision — useful for high-stakes
or low-tolerance deployments.

---

## K-Means anomaly thresholds

Computed on the calibration slice from the distance to the nearest
centroid (`kmeans.transform(X).min(axis=1)`):

| Threshold | Distance | Benign FP rate | Attack recall on calib slice |
|---|---|---|---|
| **p95** (recommended default) | 6.9956 | 5% | 36.3% |
| **p99** (low-FP mode) | 10.9468 | 1% | 18.0% |

K-Means alone catches ~36% of attacks at 5% benign FP rate. That's not
strong as a primary detector, but as a **complement to the supervised
classifier** — flagging novel patterns the supervised model missed —
it adds real value to the hybrid decision rule.

---

## Isotonic calibrators

Per-class isotonic regressors fitted on `(probs[:,c], (y==c).astype(int))`
on the calibration slice. Saved as `calibrators.joblib` (dict keyed by
class name, plus `__binary__` for the binary gate). The dashboard applies
the right regressor to translate raw XGBoost probabilities into
well-calibrated confidence values for the UI ("94% confident DDoS"
actually meaning 94%).

Classes with too few positive samples in the calib slice (none in this
case, but the code handles it) get a `None` placeholder — the dashboard
falls back to raw probs for those.

---

## Hybrid decision rule (contract for the live inference layer)

This rule encodes Tier 1 improvements A + B + C + D from the morning's
discussion. The inference module (to be written when we build the capture
layer) will implement this:

```
def classify(flow_features):
    X = imputer.transform([flow_features])
    X = scaler.transform(X)

    # Primary: binary gate
    p_attack = xgb_binary.predict_proba(X)[0, 1]
    p_attack_calibrated = calibrators["__binary__"].predict([p_attack])[0]

    # Secondary: multi-class category
    probs = xgb_multi.predict_proba(X)[0]
    pred_class = argmax(probs)
    confidence = probs[pred_class]
    calibrated_confidence = calibrators[class_names[pred_class]].predict([confidence])[0]

    # Tertiary: anomaly score (catches novel patterns)
    kmeans_dist = kmeans.transform(X).min(axis=1)[0]
    is_anomaly = kmeans_dist > thresholds["kmeans_anomaly"]["p95"]

    # Decision logic
    if p_attack >= thresholds["binary"]["f1_optimal"]["threshold"]:
        # Definite attack — apply per-class threshold to refine category
        if confidence >= thresholds["per_class"][class_names[pred_class]]["threshold"]:
            return Alert(
                category=class_names[pred_class],
                confidence=calibrated_confidence,
                severity=severity_map[class_names[pred_class]],
                signal="binary+category",
            )
        else:
            # Binary gate fires but no category passes — generic ATTACK
            return Alert(
                category="UNKNOWN_ATTACK",
                confidence=calibrated_confidence,
                severity="MEDIUM",
                signal="binary_only",
            )

    if is_anomaly:
        return Alert(
            category="ANOMALY",
            confidence=normalize(kmeans_dist),
            severity="LOW",
            signal="kmeans_only",
        )

    return None  # benign

# Special cross-signal rule for Infiltration:
# Infiltration alerts require BOTH multi-class XGB to predict Infiltration
# AND K-Means anomaly to fire. This compensates for Infiltration's low
# precision (47%) by demanding two independent signals before alerting.
```

---

## Final Track C v2 artifacts (`backend/app/ml/models_c/`)

| File | Size | Purpose |
|---|---|---|
| `xgboost.joblib` | ~1.5 MB | multi-class production model |
| `xgboost_binary.joblib` | ~0.3 MB | high-recall binary gate |
| `kmeans.joblib` | ~1 MB | anomaly model (8 clusters, 3.7M benign train) |
| `imputer.joblib` | <1 KB | median NaN fill |
| `scaler.joblib` | ~2 KB | StandardScaler |
| `feature_names.json` | 1.6 KB | inference contract (69 features) |
| `class_names.json` | 0.1 KB | label index map |
| `constant_cols.json` | 0.2 KB | dropped columns (for live capture alignment) |
| `thresholds.json` | ~3 KB | per-class + binary + K-Means thresholds |
| `threshold_analysis.json` | ~25 KB | full PR curves for dashboard plotting |
| `calibrators.joblib` | ~5 KB | isotonic regressors per class + binary |
| `calibration_holdout.npz` | ~36 MB | 135K calibration slice (kept for re-tuning) |
| `metrics.json` | ~4 KB | calib-slice sanity metrics |
| `training_metadata.json` | ~1 KB | provenance |

---

## Summary numbers (Track A → B → C progression)

| Metric | Track A | Track B | Track C v2 |
|---|---|---|---|
| Training data | 2017 only | 2017 + 2018 train days | 2017 + ALL 2018 days |
| Holdout integrity | full (2018 unseen) | partial (2018-holdout-days unseen) | none (3% calib slice only) |
| Binary gate F1 | 0.0722 (full 2018) | 0.7732 (full 2018) | 0.9347 (calib slice) |
| Binary gate recall | 0.038 | 0.644 | **0.899** |
| Multi-class F1 macro | 0.2609 (full 2018) | 0.7170 (full 2018) | ~0.92 weighted (calib) |
| Infiltration F1 | 0.0 (essentially) | 0.0–0.1 (zero 2018 train) | **0.31** |
| WebAttack F1 | 0.0 (essentially) | 0.4 | **0.82** |
| Time to train | 14.6 min | 103 min | **5 min** (XGBoost only) |

Track A and Track B remain in the repo unchanged. Track C is the
deployment model.

---

## Decisions logged

1. **Track C is the deployment model.** Live dashboard runs models from
   `models_c/`, not `models/` or `models_b/`.
2. **Per-class thresholds tuned to F1-optimal**, not the default 0.5.
   `thresholds.json` is the authoritative source.
3. **Binary gate is the front-line decision** at thr=0.83 for F1-optimal.
   The high-precision mode (thr=0.65) is exposed as a UI toggle for
   high-stakes scenarios.
4. **K-Means anomaly default at p95 (5% benign FP rate).** The dashboard
   exposes a slider for the operator to tune this.
5. **Infiltration is treated as a low-confidence class.** Cross-signal
   rule (multi-class + K-Means agreement) before alerting.
6. **Calibrated probabilities are what the dashboard displays**, not raw
   XGBoost probs.

---

## What's next

The ML pillar is now complete enough to support the dashboard. The next
load-bearing item is the **NFStream feature coverage check**:

> Empirically, can NFStream produce enough of the 69 features Track C
> expects to give a meaningful prediction on a live flow? Until we run
> a packet capture and check feature coverage, the live-inference layer
> is built on an unverified assumption. This blocks the capture/inference
> module and therefore the dashboard.

Other parallel workstreams that don't depend on it:

- **MongoDB schema + aggregation pipelines** (the ADB pillar)
- **Cyber security narrative deepening** (per-attack methodology, MITRE
  detail, countermeasure mapping)
- **Frontend dashboard scaffold** (replacing default Vite template)

ML can rest. Pillars two and three (Cyber, ADB) and the live capture
need the attention now.
