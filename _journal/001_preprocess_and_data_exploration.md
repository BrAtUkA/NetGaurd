# 001 — Data Exploration & Preprocessing Layer

**Date:** 2026-05-08  /  7:25 PM
**Phase:** ML Pipeline — Step 1 of 3  
**File created:** `backend/app/ml/preprocess.py`

---

## What Was Done

Built and validated the data loading and cleaning layer for CICIDS2017. This is the foundation every other ML file imports from — getting this right first means the training and inference layers snap in cleanly without revisiting data logic.

---

## Dataset Overview

| Property | Value |
|---|---|
| Source | Kaggle: `chethuhn/network-intrusion-dataset` |
| Raw files | 8 ISCX CSV files, one per capture day |
| Total raw rows | 2,830,743 |
| Tool that generated it | CICFlowMeter (UNB) |
| Original feature count | 79 columns (78 features + Label) |

### File breakdown

| File | Rows | Primary content |
|---|---|---|
| Monday-WorkingHours.pcap_ISCX.csv | 529,918 | Benign only |
| Tuesday-WorkingHours.pcap_ISCX.csv | 445,909 | FTP-Patator, SSH-Patator (BruteForce) |
| Wednesday-workingHours.pcap_ISCX.csv | 692,703 | DoS Hulk, GoldenEye, slowloris, Slowhttptest, Heartbleed |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | 170,366 | Web Attack variants + Infiltration |
| Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv | 288,602 | Infiltration, Bot |
| Friday-WorkingHours-Morning.pcap_ISCX.csv | 191,033 | PortScan |
| Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | 225,745 | DDoS |
| Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv | 286,467 | PortScan |

---

## Cleaning Decisions

### 1. Strip column name whitespace
CICFlowMeter outputs all column names with a leading space (e.g. `" Flow Duration"` instead of `"Flow Duration"`). Stripped on load with `.str.strip()`. This is a known quirk of this tool — every paper that uses CICIDS2017 hits it.

### 2. Replace inf / -inf with NaN
CICFlowMeter computes `Bytes/s = total_bytes / duration`. If a flow has zero duration (single-packet flows), this produces `inf`. There were enough of these across the 2.8M row dataset that leaving them in would corrupt any tree or gradient model. Replaced before any numeric coercion.

### 3. Coerce to numeric, fill NaN with column median
Some columns have string artifacts (`"Infinity"` as a literal string in older CICFlowMeter builds). `pd.to_numeric(..., errors='coerce')` converts these to NaN, then fills with the column median. Median chosen over mean because the feature distributions are heavily skewed (many packet timing features have long tails).

### 4. Drop zero-variance (constant) columns
8 columns were entirely constant across the full dataset and dropped automatically:
- `Bwd PSH Flags`
- `Bwd URG Flags`
- `Fwd Avg Bytes/Bulk`
- `Fwd Avg Packets/Bulk`
- `Fwd Avg Bulk Rate`
- `Bwd Avg Bytes/Bulk`
- `Bwd Avg Packets/Bulk`
- `Bwd Avg Bulk Rate`

These carry zero discriminative power and would waste model capacity. Final feature count: **70**.

### 5. Drop duplicate rows
308,381 exact duplicate rows removed. These were concentrated in `Monday-WorkingHours.pcap_ISCX.csv` (pure benign traffic). Duplicates would inflate model confidence on benign class during training — misleading metrics.

---

## Label Taxonomy Decision

Raw CICIDS2017 has 14+ distinct label strings. Mapped them into **8 canonical attack groups** for two reasons:
1. Reduces extreme class imbalance (e.g. DoS Hulk + DoS GoldenEye + slowloris + Slowhttptest + Heartbleed all become `DoS`)
2. Maps cleanly to MITRE ATT&CK categories for the Cyber Security submission

| Raw Label(s) | Canonical Group |
|---|---|
| BENIGN | BENIGN |
| DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest, Heartbleed | DoS |
| DDoS | DDoS |
| PortScan | PortScan |
| FTP-Patator, SSH-Patator | BruteForce |
| Bot | Bot |
| Web Attack – Brute Force/XSS/Sql Injection | WebAttack |
| Infiltration | Infiltration |

---

## Bug Found and Fixed: WebAttack Labels Dropped

**Problem:** First run dropped 2,143 rows as "unrecognised labels" — the entire WebAttack class was missing from the output.

**Root cause:** The CICFlowMeter-generated CSV uses a UTF-8 replacement character (`\ufffd`, displayed as `?`) as the dash separator in `"Web Attack ? Brute Force"` — not the em-dash (`\u2013`) that appears in the UNB documentation and most published code that references this dataset. The original label map only covered the em-dash variant.

**Fix:** Added all three dash variants to `LABEL_GROUP` (`\u2013` em-dash, `\u2014` em-dash, `\ufffd` replacement char) plus a regex fallback in `encode_labels()` that catches any `"Web Attack ..."` string that still falls through the exact-match map.

---

## Final Validated Dataset Stats

| Metric | Value |
|---|---|
| Total samples after cleaning | 2,522,362 |
| Feature count | 70 |
| Class count | 8 |

| Class | Count | % of total |
|---|---|---|
| BENIGN | 2,096,484 | 83.1% |
| DoS | 193,759 | 7.7% |
| DDoS | 128,016 | 5.1% |
| PortScan | 90,819 | 3.6% |
| WebAttack | 2,143 | 0.085% |
| BruteForce | 9,152 | 0.36% |
| Bot | 1,953 | 0.077% |
| Infiltration | 36 | 0.0014% — **extremely rare** |

---

## Key Design Decisions for Downstream Steps

- **`feature_names` list** — returned by `get_feature_matrix()` and will be saved to `models/feature_names.json`. This is the contract between the training pipeline and the NFStream live capture layer. The capture layer uses it to build the correct 70-column vector from live flow stats in the right column order.
- **`class_names` list** — returned by `encode_labels()` and saved to `models/class_names.json`. The inference layer uses it to translate integer model output back to human-readable attack category strings for MongoDB and the dashboard.
- **Two label arrays** — `y_binary` (0/1) and `y_multi` (0–7 integer index) both returned. Binary models (Logistic Regression, SVM) train on `y_binary`. Multi-class models train on `y_multi`.
- **float32** — feature matrix cast to `float32` rather than `float64`. Halves memory for 2.5M rows × 70 cols and is required for PyTorch/CUDA compatibility in future steps.

---

## Next Step

**Step 2: `train.py`**
- Stratified train/test split (80/20), preserving class ratios
- SMOTE on training set only (never on test — that leaks)
- StandardScaler fit on training set, applied to test
- Train 6 supervised models: Logistic Regression, KNN, Decision Tree, SVM, Random Forest, XGBoost (GPU)
- Train 1 unsupervised model: K-Means clustering
- Save all trained model objects + scaler to `models/`
