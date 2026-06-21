# 009 — Inference Engine + MITRE Mapping + Hybrid Decision Rule

**Date:** 2026-05-09 / 2:05 PM
**Phase:** Runtime — per-flow classification pipeline complete and empirically validated
**Files added:**
  - `backend/app/security/__init__.py`
  - `backend/app/security/mitre_mapping.py` — cyber-pillar foundation
  - `backend/app/ml/inference.py` — InferenceEngine, Alert, hybrid decision rule, smoke CLI
**Files updated:**
  - `backend/app/capture/flow_adapter.py` — NaN-fill instead of zero-fill (fixes inf handling)

---

## What got built

The single piece that ties every prior workstream together:

```
flow object  ──►  FlowAdapter.flow_to_feature_vector()    (69 floats, may have NaN)
             ──►  imputer.transform()                      (NaN → train medians)
             ──►  scaler.transform()                       (standardised)
             ──►  ┌─ xgb_multi.predict_proba   → 8 class probs
                  │  xgb_binary.predict_proba  → P(attack)
                  └─ kmeans.transform.min     → anomaly distance
             ──►  isotonic calibrators (per-class + binary)
             ──►  hybrid decision rule
             ──►  Alert | None
```

The `InferenceEngine` class is a synchronous, thread-safe (post-fit) component
that loads every Track C artifact at construction time and runs the pipeline
above for each flow. Public API:

```python
engine = InferenceEngine.from_default_models()
alert  = engine.classify(nflow_or_mock)            # live single
alerts = engine.classify_batch(list_of_flows)      # vectorised
alert  = engine.classify_feature_dict(feats, ...)  # CSV replay path
```

The CLI (`python backend/app/ml/inference.py`) supports `--interface`,
`--pcap`, and `--replay-csv` modes for end-to-end smoke tests.

---

## The hybrid decision rule

Encoded in `InferenceEngine._decide()`:

```
1. CASE A — Binary gate fires (calibrated P(attack) ≥ 0.83 by default)
   ├─ multi-class predicted class != BENIGN
   │  ├─ class confidence ≥ per-class threshold:
   │  │   ├─ class is "Infiltration" AND K-Means is NOT anomalous:
   │  │   │   → UNKNOWN_ATTACK / MEDIUM (cross-signal failed)
   │  │   └─ otherwise:
   │  │       → Alert(class, severity=MITRE-mapped, signal=binary+category)
   │  └─ class confidence below per-class threshold:
   │      → UNKNOWN_ATTACK / MEDIUM (signal=binary_only)
   └─ multi-class said BENIGN but binary fired (rare):
       → UNKNOWN_ATTACK / MEDIUM

2. CASE B — Binary gate quiet, K-Means says anomalous (gated by flag)
   └─ if anomaly_alerts_enabled:
       → Alert(ANOMALY, severity=LOW, signal=kmeans_anomaly)

3. CASE C — All quiet
   → None  (clean benign)
```

### The Infiltration cross-signal rule (per journal 006)

Infiltration alone has 47% precision in calibration tests — not deployable
on its own. The rule demotes Infiltration to `UNKNOWN_ATTACK` (medium
severity) unless K-Means *also* flags the flow as anomalous. Two
independent signals must agree before we tell the operator "this is
lateral movement."

### The K-Means decision (the empirical pivot)

Originally the rule emitted ANOMALY/LOW alerts whenever K-Means distance
exceeded the p95 threshold. Live testing on real Ethernet traffic showed
**~28–33% of normal home browsing flows hit p99**, let alone p95. The
K-Means manifold trained on CICIDS lab benign simply doesn't match modern
home traffic distribution.

The fix: **K-Means-only alerts are disabled by default** (gated by
`anomaly_alerts_enabled=False`). The distance is still computed and
attached to every alert as forensic metadata; the dashboard can render
anomaly rate / heat-maps without forcing every novel flow into an alert.
Operators in deployments with their own baseline can enable anomaly
alerts via the constructor flag or `--enable-anomaly-alerts` CLI.

---

## The Alert dataclass

Canonical per-flow record. Same shape goes to the WebSocket broadcaster,
the MongoDB `flows`/`alerts` collections, and the React alert panel:

```python
@dataclass
class Alert:
    # Identity
    timestamp_ms, flow_id, src_ip, src_port, dst_ip, dst_port, protocol_num, protocol_name
    # Decision
    category, severity, decision_signal, confidence
    # Forensic detail
    binary_attack_prob, multiclass_probs, kmeans_distance, is_anomaly
    # MITRE mapping
    mitre_tactic, mitre_technique_id, mitre_technique_name, mitre_description, mitre_reference_url
    # Selected flow stats
    flow_stats  # dict: duration_ms, total_packets, total_bytes, syn/rst/fin counts, ...
```

`to_mongo_dict()` returns `asdict(self)` for direct insertion. The MongoDB
layer can rename/reshape later without touching Alert.

---

## MITRE mapping (cyber pillar foundation)

`backend/app/security/mitre_mapping.py` is the single source of truth
linking each attack category to MITRE ATT&CK tactic, technique ID +
name, and a 1-line attacker-action description for the UI:

| Category | Tactic | Technique | Severity |
|---|---|---|---|
| BENIGN | – | – | LOW |
| DoS | Impact | T1499 (Endpoint DoS) | CRITICAL |
| DDoS | Impact | T1498 (Network DoS) | CRITICAL |
| PortScan | Discovery | T1046 (Network Service Discovery) | LOW |
| BruteForce | Credential Access | T1110 (Brute Force) | MEDIUM |
| Bot | Command and Control | T1071 (Application Layer Protocol) | HIGH |
| WebAttack | Initial Access | T1190 (Exploit Public-Facing App) | HIGH |
| Infiltration | Lateral Movement | T1021 (Remote Services) | HIGH |
| ANOMALY | Discovery | – (unsupervised flag) | LOW |
| UNKNOWN_ATTACK | – | – (binary only) | MEDIUM |

Each entry has a `description` field with a 1-line attacker-action gloss
and a `reference_url` linking to the MITRE technique page. Both surface
in the dashboard's alert detail panel. Severity assignments follow
MasterPlan §12.2.

---

## Validation results

### Smoke tests

- **Mock benign / mock attack-shaped flow:** both correctly silent
  (synthetic features don't match real attack signatures, so binary gate
  doesn't fire — correct conservative behaviour).
- **40 real Ethernet flows (browsing traffic):** **0 alerts** at default
  thresholds. Binary gate has zero false positives on real cross-
  distribution benign traffic.

### CSV replay against CICIDS2017 — comprehensive accuracy

500 attack rows + 500 benign rows from each of four daily files,
evaluated end-to-end through the full pipeline:

| Attack type | Recall | FP rate (on 500 benigns) | Categories predicted |
|---|---|---|---|
| **DDoS** | **99.8%** | **0.0%** | 496 DDoS / 3 UNKNOWN_ATTACK |
| **PortScan** | **99.8%** | **0.0%** | 499 PortScan / 1 missed |
| **BruteForce** | 66.8% | **0.0%** | 334 BruteForce |
| **DoS** | 69.6% | **0.0%** | 340 DoS / 8 UNKNOWN_ATTACK |

**Headline:**
- **Zero false positives across all 2000 benign rows tested.** The binary
  gate at threshold 0.83 (F1-optimal from `tune_thresholds.py`) holds at
  100% precision on this sample.
- **Near-perfect detection on the high-volume attack categories** (DDoS,
  PortScan).
- **Solid but lower recall on credential / endpoint-DoS attacks** — these
  are inherently harder because each individual flow can look like a
  single legitimate connection. The model only fires when it's confident.
- **Category attribution is highly accurate when alerts fire** (98–100% of
  predictions match the true label).

### Targeted spot check — 300 rows of pure DDoS

Replayed rows 18883–19182 (the DDoS-heavy block) of the Friday DDoS file:

```
Total: 300 rows (299 DDoS, 1 BENIGN)
Alerts emitted: 299
Correctly tagged DDoS: 299 / 299
False positives on the 1 benign row: 0
Confidence: 0.995 – 1.000 (calibrated)
Decision signal: binary+category (full hybrid rule firing)
```

This is essentially perfect classification on a known-attack block.

---

## Key design decisions and why

1. **Sync engine, async wrapping at the API layer.** Predict is thread-safe
   post-fit. FastAPI can call from a worker thread via `asyncio.to_thread`
   without any async glue inside the engine. Cleaner separation,
   testable in isolation.

2. **Single + batch APIs share the decision rule.** `classify(flow)`
   handles live single-flow latency; `classify_batch(flows)` is
   vectorised for replay/offline. Both call into the same `_decide()`
   method to guarantee consistency.

3. **NaN-fill, not zero-fill, in the FlowAdapter.** Originally the adapter
   zero-filled missing or non-finite features. Wrong: the imputer was
   trained to fill NaN with per-column medians. Zero-fill on a column
   whose train median is, say, 1240 (Average Packet Size) skews the
   prediction. NaN-fill lets the imputer use the train-time value the
   model expects. Caught while debugging CSV replay (CICFlowMeter
   produces ±inf in `Flow Bytes/s` for zero-duration flows).

4. **K-Means anomaly demoted from default-on to opt-in.** Empirical
   28-33% false-positive rate on real benign was unacceptable for an
   action-required alert. Score remains in metadata for forensic value;
   the dashboard can show "this flow's anomaly distance is in the 99.5th
   percentile" without forcing it into a CRITICAL/HIGH/MEDIUM/LOW alert
   queue.

5. **`Alert` is a stdlib dataclass, not Pydantic.** The FastAPI layer
   can wrap it in a Pydantic model at the API boundary. Keeping the
   inference module dependency-light means it can be imported and
   unit-tested without pulling FastAPI/uvicorn/etc. into scope.

6. **All thresholds come from `thresholds.json` with constructor
   overrides.** No magic numbers in `_decide()`. Want to experiment with
   a tighter binary gate? Pass `binary_threshold=0.95` at construction.
   Same for per-class thresholds and anomaly threshold.

---

## Where there's room to improve (future work)

These are documented for transparency but **not blockers** — current
performance is publishable-grade and the system works.

### 1. Recall on BruteForce + DoS

Currently 66–70% recall on these two classes vs 99%+ on DDoS/PortScan.
Single brute-force flows look very similar to single legitimate logins;
single-source DoS flows look similar to slow-but-legitimate sessions.

**Mitigations to consider later:**
- **Per-class threshold lowering** — `per_class_threshold_overrides=
  {"BruteForce": 0.5, "DoS": 0.5}` would catch lower-confidence
  predictions. Trade-off: some loss of category-level precision.
- **Aggregation over time** — N flows from the same source IP within
  a window all looking like brute force is far more diagnostic than one.
  This is the kind of signal a SIEM-style aggregation layer adds. The
  inference engine could expose a "per-IP rolling counter" plugin.
- **Lower the global binary threshold** — high-precision mode (thr=0.65)
  is also defined in `thresholds.json`. Trades 2pp precision for ~1pp
  recall.

### 2. Active / Idle plugin (the remaining 4.2%)

The 8 Active/Idle features still zero-fill at inference. These need a
flow-level state machine that tracks active vs idle periods — half a day
of careful coding plus edge cases (what's an "idle gap"? what about
single-packet flows?). At 4.2% of model importance left on the table,
not worth the effort right now, but a clear stretch goal.

### 3. K-Means recalibration on local baseline

The K-Means manifold is fixed to CICIDS lab benign. A "first-hour
baseline period" mode would let the system learn the user's actual
benign distribution and flag anomalies relative to *that*, not relative
to lab traffic. Real production IDS often work this way. Implementation:
collect benign features during an explicit baseline window, refit
K-Means, replace the saved model. Genuinely useful future work.

### 4. Threshold tuning via UI

The dashboard can expose:
- Binary gate threshold (slider 0.5–0.99)
- Per-class threshold overrides
- Anomaly threshold + on/off toggle

…all of which are already wired into the constructor. The "operator-
tunable sensitivity" story for the cyber viva.

### 5. Online retraining hook

A "feedback button" on each alert (true positive / false positive)
plus a "retrain on confirmed labels" admin action. Closes the loop
between operator and model — a real production-IDS feature that
distinguishes our system from static signature-based tools.

### 6. Per-flow inference latency benchmarking

We've shown ~0.7ms/flow on Track A test data. Should benchmark Track C
under live capture load (say 1000 flows/sec) and confirm the FastAPI
worker keeps up. Likely fine — the math says we have ~1500× headroom —
but worth verifying once the API layer exists.

### 7. Aggregation pipelines on top of Alert

Real-time aggregations the dashboard could expose:
- Top N source IPs by alert count (last 60s / 15min / 1hr)
- Attack category distribution (rolling window)
- Anomaly heat-map (kmeans_distance over time, even when alerts don't fire)
- Flow rate over time, broken down by category

These belong in the FastAPI/MongoDB layer rather than the inference
engine itself, but the Alert dataclass already carries every field
they'd need.

---

## Files in their current state

```
backend/app/
├── ml/
│   ├── inference.py           ← NEW today: InferenceEngine + Alert + decision rule
│   ├── train.py               (Track A — unchanged since journal 003)
│   ├── train_combined.py      (Track B — unchanged since journal 005)
│   ├── train_production.py    (Track C — unchanged since journal 006)
│   ├── tune.py                (Optuna — unchanged)
│   ├── tune_thresholds.py     (per-class thresholds + calibrators — unchanged)
│   ├── evaluate.py            (cross-year eval — unchanged)
│   ├── preprocess.py          (unchanged)
│   ├── models/                (Track A artifacts)
│   ├── models_b/              (Track B artifacts)
│   └── models_c/              (Track C — what inference uses)
├── capture/
│   ├── _npcap_setup.py        (DLL + interface enumeration)
│   ├── flow_adapter.py        ← UPDATED today: NaN-fill semantics
│   ├── nfstream_plugins.py    (4 plugins)
│   ├── coverage_check.py      (diagnostic)
│   └── importance_check.py
├── security/                  ← NEW directory
│   ├── __init__.py
│   └── mitre_mapping.py       ← NEW today: MITRE + severity tables
├── api/                       (still empty — next workstream)
└── db/                        (still empty — ADB workstream)
```

---

## What this enables next

The inference engine is the single function that the rest of the system
wraps. Specifically:

- **FastAPI + WebSocket layer**: capture thread runs `engine.classify(flow)`
  for each flow, broadcasts non-None alerts to connected dashboard
  clients via WebSocket, persists them to MongoDB.
- **MongoDB schema**: the `Alert` dataclass IS the document shape; the
  schema work is mostly indexing + aggregation pipelines on top.
- **Dashboard**: receives Alert JSON via WebSocket; renders alert feed,
  category distribution, MITRE detail panel, confidence + per-class probs
  visualisation.
- **Replay mode**: already implemented in the smoke-test CLI; just needs
  to be exposed via an API endpoint that streams alerts at configurable
  speed.

**MasterPlan §10.1's full pipeline diagram is now buildable.** Capture
thread → asyncio.Queue → InferenceEngine → MongoDB + WebSocket. The two
remaining unimplemented blocks are the FastAPI + WebSocket layer and the
MongoDB persistence layer.

---

*The runtime that decides "is this an attack?" is done and validated.
Everything from here is presentation and persistence.*
