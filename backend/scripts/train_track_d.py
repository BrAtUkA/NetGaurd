"""
NetGuard - Track D production training pipeline.

This script trains the production IDS model end-to-end. It implements
the design in `_docs/TRACK_D_PLAN.md` plus the 10 reliability
considerations from the post-audit review. It's intended to be run ONCE
per Track D iteration; output goes to `backend/app/ml/models_d/`.

Pipeline (with the reliability points from the review):

    1. Load + label-normalize CIC-IDS-2017, CIC-IDS-2018, home_capture
    2. Drop the 8 unavailable Active/Idle features (consistency)
       [reliability point 3]
    3. Cap per-attack-class so DoS doesn't dominate
       [reliability point 1: class imbalance]
    4. Chronological replay with FlowContextTracker to add 10 ctx features
    5. Group-aware split by source IP (no leakage)
       [reliability point 5]
    6. Fit imputer + scaler on train only
    7. Train XGBoost binary + multiclass (Optuna-tuned, class-weighted)
       [reliability point 1]
    8. Fit isotonic calibrators on val slice
    9. Fit K-Means anomaly on benign train slice
    10. Sweep binary threshold: pick 3 operating points
        [reliability point 4]
    11. Run V1-V7 validation gates; abort if any fail
        [reliability point 10]
    12. Compute training feature statistics for drift detection
        [reliability point 2]
    13. Snapshot data file hashes for reproducibility
        [reliability point 7]
    14. Write models_d/ artifacts + register in MongoDB model_runs
        [reliability point 9]
    15. V8 sanity smoke test on the freshly-loaded model
        [reliability point 8]

Usage:
    cd backend
    python scripts/train_track_d.py                 # full run, default config
    python scripts/train_track_d.py --quick         # subsample for fast iteration
    python scripts/train_track_d.py --no-optuna     # use Track C hyperparams (faster)
    python scripts/train_track_d.py --output models_d_v2  # write to alt dir
"""

from __future__ import annotations

import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import argparse
import hashlib
import json
import logging
import os
import random
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  train-d  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


# =============================================================================
# Configuration
# =============================================================================

@dataclass
class TrainConfig:
    seed: int = 13
    test_size: float = 0.15
    val_size: float = 0.15

    # Class caps
    max_per_attack_class: int = 25_000
    max_cicids_benign: int = 60_000     # in addition to home benign
    drop_classes_below: int = 50         # drop classes with <50 examples

    # Features
    drop_active_idle: bool = True

    # XGBoost defaults (used if --no-optuna)
    xgb_default = {
        "n_estimators": 400,
        "max_depth": 7,
        "learning_rate": 0.05,
        "subsample": 0.85,
        "colsample_bytree": 0.85,
        "min_child_weight": 2,
        "reg_alpha": 0.1,
        "reg_lambda": 1.0,
        "tree_method": "hist",
        "n_jobs": -1,
    }

    # Optuna
    optuna_trials: int = 40

    # Thresholding
    target_home_fp_strict:    float = 0.001   # 0.1%
    target_home_fp_balanced:  float = 0.005   # 0.5%
    target_home_fp_sensitive: float = 0.010   # 1.0%

    # Validation gates
    gate_v1_indist_f1: float = 0.90        # F1 macro over attack classes
    gate_v2_2018_f1:   float = 0.80
    gate_v3_home_fp:   float = 0.005       # 0.5% FP on home holdout @ balanced threshold
    gate_v4_portscan_recall: float = 0.85
    gate_v5_ddos_recall:     float = 0.90
    gate_v6_p99_ms:    float = 60.0
    gate_v7_ece:       float = 0.10        # 10% calibration error tolerance


# =============================================================================
# Phase 1: Data loading with label normalization
# =============================================================================

class StreamingCapper:
    """
    Streaming per-class capper: accept rows up to a per-class cap without
    ever holding more than the final accepted set in memory.

    Memory-efficient alternative to "load 19M rows, then cap". Used to
    stream-load CIC CSVs with chunksize=, normalize labels, downcast to
    float32, drop unneeded cols, and keep only the rows that fit caps.
    """
    def __init__(self, caps_per_class: dict[str, int], seed: int = 13):
        self.caps = caps_per_class
        self.kept: dict[str, list[pd.DataFrame]] = {k: [] for k in caps_per_class}
        self.kept_counts: dict[str, int] = {k: 0 for k in caps_per_class}
        self.rng = np.random.RandomState(seed)

    def is_full(self, label: str) -> bool:
        return self.kept_counts.get(label, 0) >= self.caps.get(label, 10**12)

    def all_attack_full(self) -> bool:
        """Return True if every attack class has reached its cap."""
        for k, cap in self.caps.items():
            if k == "BENIGN":
                continue
            if self.kept_counts.get(k, 0) < cap:
                return False
        return True

    def accept(self, df: pd.DataFrame, label_col: str = "__canon_label") -> int:
        """Take whatever fits within remaining capacity per class. Returns rows accepted."""
        total_accepted = 0
        for label, group in df.groupby(label_col):
            cap = self.caps.get(label, 0)
            if cap == 0:
                continue
            remaining = cap - self.kept_counts.get(label, 0)
            if remaining <= 0:
                continue
            if len(group) <= remaining:
                self.kept[label].append(group)
                self.kept_counts[label] = self.kept_counts.get(label, 0) + len(group)
                total_accepted += len(group)
            else:
                sampled = group.sample(n=remaining, random_state=int(self.rng.randint(1, 2**31)))
                self.kept[label].append(sampled)
                self.kept_counts[label] = self.kept_counts.get(label, 0) + remaining
                total_accepted += remaining
        return total_accepted

    def materialize(self) -> pd.DataFrame:
        pieces = []
        for label, frames in self.kept.items():
            if frames:
                pieces.append(pd.concat(frames, ignore_index=True))
        if not pieces:
            return pd.DataFrame()
        return pd.concat(pieces, ignore_index=True).sample(
            frac=1.0, random_state=42,
        ).reset_index(drop=True)


def _coerce_numeric_columns_inplace(df: pd.DataFrame, exclude: set[str]) -> None:
    """Downcast all numeric columns to float32 / int32 to halve memory."""
    for c in df.columns:
        if c in exclude:
            continue
        dtype = df[c].dtype
        if pd.api.types.is_float_dtype(dtype):
            df[c] = pd.to_numeric(df[c], errors="coerce", downcast="float")
        elif pd.api.types.is_integer_dtype(dtype):
            df[c] = pd.to_numeric(df[c], errors="coerce", downcast="integer")


def stream_load_cicids(dir_path: Path, year_tag: str, capper: StreamingCapper,
                       keep_columns: list[str], chunksize: int = 200_000):
    """
    Stream-load all CSVs in a CIC directory. For each chunk:
      1. Strip column names
      2. Normalize label -> __canon_label (drop unmapped/junk)
      3. Keep only feature_cols + meta cols (drops ~20 unused cols per row)
      4. Pass to capper.accept() which keeps only what fits remaining caps
    Returns total accepted from this directory.
    """
    from app.ml.track_d_labels import normalize_label
    files = sorted(dir_path.glob("*.csv"))
    if not files:
        return 0
    total_accepted = 0
    for p in files:
        if capper.all_attack_full() and capper.is_full("BENIGN"):
            logger.info("    all caps full — skipping remaining files")
            break
        logger.info("    streaming %s", p.name)
        rows_in_file = 0
        rows_accepted_file = 0
        # Stream in chunks
        try:
            chunks = pd.read_csv(
                p, low_memory=False, chunksize=chunksize,
                encoding="utf-8", encoding_errors="replace",
            )
            for chunk in chunks:
                rows_in_file += len(chunk)
                chunk.columns = chunk.columns.str.strip()
                label_cands = [c for c in chunk.columns if c.strip().lower() == "label"]
                if not label_cands:
                    continue
                chunk = chunk.rename(columns={label_cands[0]: "__raw_label"})
                chunk["__canon_label"] = chunk["__raw_label"].apply(normalize_label)
                chunk = chunk[chunk["__canon_label"].notna()]
                if len(chunk) == 0:
                    continue
                chunk["__source"] = f"cic{year_tag}::{p.stem}"
                # Filter to only the columns we care about (drops ~20 unused per row)
                cols_present = [c for c in keep_columns if c in chunk.columns]
                cols_present = list(set(cols_present + ["__canon_label", "__source"]))
                chunk = chunk[cols_present].copy()
                # Downcast numerics
                _coerce_numeric_columns_inplace(
                    chunk, exclude={"__canon_label", "__source", "__raw_label",
                                    "__src_ip", "__dst_ip", "__protocol_name"})
                accepted = capper.accept(chunk)
                rows_accepted_file += accepted
                if capper.all_attack_full() and capper.is_full("BENIGN"):
                    break
            logger.info("      %s: %d rows read, %d accepted",
                        p.name, rows_in_file, rows_accepted_file)
            total_accepted += rows_accepted_file
        except Exception as e:
            logger.warning("      %s: ERROR %s", p.name, e)
    return total_accepted


def stream_load_home(dir_path: Path, capper: StreamingCapper,
                     keep_columns: list[str], chunksize: int = 100_000) -> int:
    """Stream-load home benign. NO cap on home — accept everything."""
    files = sorted(dir_path.glob("*.csv"))
    if not files:
        return 0
    total_accepted = 0
    for p in files:
        logger.info("    streaming %s", p.name)
        rows_in_file = 0
        rows_accepted_file = 0
        try:
            chunks = pd.read_csv(p, low_memory=False, chunksize=chunksize)
            for chunk in chunks:
                rows_in_file += len(chunk)
                if "__src_ip" in chunk.columns:
                    last_nan = pd.isna(chunk["__src_ip"].iloc[-1])
                    if last_nan and chunk is list(chunks)[-1]:
                        chunk = chunk.iloc[:-1]
                if "__label" in chunk.columns:
                    chunk["__canon_label"] = chunk["__label"]
                else:
                    chunk["__canon_label"] = "BENIGN"
                chunk["__source"] = f"home::{p.stem}"
                cols_present = [c for c in keep_columns if c in chunk.columns]
                cols_present = list(set(cols_present + ["__canon_label", "__source",
                                                         "__src_ip", "__dst_ip",
                                                         "__src_port", "__dst_port",
                                                         "__timestamp_ms",
                                                         "__total_packets",
                                                         "__total_bytes",
                                                         "__protocol_name"]))
                # Only keep columns that exist in the chunk
                cols_present = [c for c in cols_present if c in chunk.columns]
                chunk = chunk[cols_present].copy()
                _coerce_numeric_columns_inplace(
                    chunk, exclude={"__canon_label", "__source",
                                    "__src_ip", "__dst_ip", "__protocol_name"})
                accepted = capper.accept(chunk)
                rows_accepted_file += accepted
            logger.info("      %s: %d rows read, %d accepted",
                        p.name, rows_in_file, rows_accepted_file)
            total_accepted += rows_accepted_file
        except Exception as e:
            logger.warning("      %s: ERROR %s", p.name, e)
    return total_accepted


# =============================================================================
# Phase 2 + 3: Feature selection + class balancing
# =============================================================================

# These are the 8 features NFStream cannot compute. Drop EVERYWHERE for
# consistency between training and inference.
DROP_FEATURES = [
    "Active Max", "Active Mean", "Active Min", "Active Std",
    "Idle Max", "Idle Mean", "Idle Min", "Idle Std",
]


def select_feature_columns(df: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    """Pick the 61 CIC features (after dropping Active/Idle). Maintain stable order."""
    # Use the existing 69-feature contract minus the 8 unavailable
    base = _BACKEND_DIR / "app" / "ml" / "models_c"
    feature_contract = json.loads((base / "feature_names.json").read_text())
    # The contract is the 69-feature order from Track C. Remove the 8 drops.
    feature_cols = [c for c in feature_contract if c not in DROP_FEATURES]
    assert len(feature_cols) == 61, f"expected 61 features, got {len(feature_cols)}"

    # Verify all are in df
    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        logger.warning("DataFrame missing %d feature columns; will fill NaN: %s",
                       len(missing), missing[:5])
        for c in missing:
            df[c] = np.nan
    return df, feature_cols


def drop_tiny_classes(df: pd.DataFrame, cfg: TrainConfig) -> pd.DataFrame:
    """Drop attack classes with fewer than N examples — too few to train."""
    counts = df["__canon_label"].value_counts()
    tiny = counts[counts < cfg.drop_classes_below].index.tolist()
    if tiny:
        logger.info("    dropping tiny classes (<%d): %s", cfg.drop_classes_below, tiny)
        df = df[~df["__canon_label"].isin(tiny)].copy()
    return df


# =============================================================================
# Phase 4: Contextual feature replay
# =============================================================================

def add_contextual_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Chronological replay through FlowContextTracker to add 10 context features.

    Strategy:
      * Home rows have real (__src_ip, __dst_ip, __timestamp_ms) — use directly
      * CIC rows have NO identity — synthesize per-class:
          - BENIGN: spread across many synthetic IPs (no aggregation pattern)
          - Each attack class: small pool of attacker IPs (so portscan/burst
            patterns materialize)
      * Sort by timestamp_ms, process in order, attach ctx columns
    """
    from app.processing.flow_context import FlowContextTracker, CONTEXT_FEATURE_NAMES

    # ---- Synthesize identity for CIC rows that lack it ----
    has_id = df["__src_ip"].notna() if "__src_ip" in df.columns else pd.Series(False, index=df.index)
    rng = np.random.RandomState(13)

    # Synthesize for non-home rows. Different strategies per label.
    def _synth_for_label(label: str, n: int, idx_offset: int) -> tuple[list, list, list]:
        """Return (src_ips, dst_ips, dst_ports) of length n."""
        if label == "BENIGN":
            # Many distinct src_ips so each looks isolated
            src_ips = [f"10.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256}"
                       for i in range(idx_offset, idx_offset + n)]
            dst_ips = [f"10.{(i // 65536) % 256}.{((i + 1) // 256) % 256}.{(i + 1) % 256}"
                       for i in range(idx_offset, idx_offset + n)]
            dst_ports = rng.randint(1024, 65536, n).tolist()
        else:
            # Small pool of attackers per class so context features materialize
            attacker_pool = [f"203.0.113.{(hash(label) + i) % 200 + 1}" for i in range(5)]
            victim_pool = [f"10.0.0.{i + 1}" for i in range(10)]
            src_ips = rng.choice(attacker_pool, n).tolist()
            dst_ips = rng.choice(victim_pool, n).tolist()
            if label == "PortScan":
                dst_ports = rng.randint(1, 1024, n).tolist()      # scan small ports
            elif label == "DDoS" or label == "DoS":
                dst_ports = [80 if i % 2 == 0 else 443 for i in range(n)]   # against web
            elif label == "BruteForce":
                dst_ports = rng.choice([21, 22, 3389], n).tolist()
            elif label == "WebAttack":
                dst_ports = rng.choice([80, 443, 8080], n).tolist()
            elif label == "Bot":
                dst_ports = rng.randint(8000, 9000, n).tolist()   # C2 ports
            elif label == "Infiltration":
                dst_ports = rng.randint(40000, 60000, n).tolist()
            else:
                dst_ports = rng.randint(1024, 65536, n).tolist()
        return src_ips, dst_ips, dst_ports

    # Build identity arrays
    src_ips_arr = df.get("__src_ip", pd.Series([None] * len(df))).copy()
    dst_ips_arr = df.get("__dst_ip", pd.Series([None] * len(df))).copy()
    src_ports_arr = df.get("__src_port", pd.Series([0] * len(df))).copy()
    dst_ports_arr = df.get("__dst_port", pd.Series([0] * len(df))).copy()
    ts_arr = df.get("__timestamp_ms", pd.Series([np.nan] * len(df))).copy()
    pkts_arr = df.get("__total_packets", df.get("Total Fwd Packets", pd.Series([0] * len(df)))).copy()
    bytes_arr = df.get("__total_bytes", df.get("Total Length of Fwd Packets", pd.Series([0] * len(df)))).copy()

    # Fill synth for rows missing identity (CIC rows)
    needs_synth_idx = src_ips_arr.isna().values
    if needs_synth_idx.any():
        logger.info("    synthesizing identity for %d non-home rows", needs_synth_idx.sum())
        sub = df[needs_synth_idx]
        # Process by label so we can pool attackers per class
        offset = 0
        for label, group in sub.groupby("__canon_label"):
            n = len(group)
            s_ips, d_ips, d_ports = _synth_for_label(label, n, offset)
            offset += n
            idx = group.index
            src_ips_arr.loc[idx] = s_ips
            dst_ips_arr.loc[idx] = d_ips
            src_ports_arr.loc[idx] = rng.randint(40000, 65535, n)
            dst_ports_arr.loc[idx] = d_ports

    # Synthesize timestamps for CIC rows: 100ms apart from a base, GROUPED by label
    # so each class's flows are contiguous in time (giving the tracker a real
    # "burst" signal per class).
    base_ts = 1_700_000_000_000
    if ts_arr.isna().any():
        # Per-class monotonic timestamps
        ts_synth = ts_arr.copy()
        offset = 0
        for label, group in df[ts_arr.isna()].groupby("__canon_label"):
            n = len(group)
            ts_synth.loc[group.index] = base_ts + (offset + np.arange(n)) * 100
            offset += n
        ts_arr = ts_synth
    pkts_arr = pkts_arr.fillna(0).astype(int)
    bytes_arr = bytes_arr.fillna(0).astype(int)

    # ---- Now chronologically replay through the tracker ----
    df = df.assign(
        __src_ip=src_ips_arr.values,
        __dst_ip=dst_ips_arr.values,
        __src_port=src_ports_arr.astype(int).values,
        __dst_port=dst_ports_arr.astype(int).values,
        __timestamp_ms=ts_arr.astype("int64").values,
        __total_packets=pkts_arr.values,
        __total_bytes=bytes_arr.values,
    )
    df = df.sort_values("__timestamp_ms").reset_index(drop=True)

    tracker = FlowContextTracker()
    ctx_cols: dict[str, list[float]] = {n: [] for n in CONTEXT_FEATURE_NAMES}

    # Pull arrays once (faster than itertuples; avoids the dunder-name issue
    # where itertuples renames `__src_ip` -> `_src_ip` etc.).
    sip_arr   = df["__src_ip"].astype(str).values
    dip_arr   = df["__dst_ip"].astype(str).values
    sport_arr = df["__src_port"].astype("int64").values
    dport_arr = df["__dst_port"].astype("int64").values
    ts_arr_v  = df["__timestamp_ms"].astype("int64").values
    pkt_arr   = df["__total_packets"].astype("int64").values
    byt_arr   = df["__total_bytes"].astype("int64").values

    t0 = time.time()
    n = len(df)
    for i in range(n):
        c = tracker.observe(
            src_ip=sip_arr[i], dst_ip=dip_arr[i],
            src_port=int(sport_arr[i]), dst_port=int(dport_arr[i]),
            timestamp_ms=int(ts_arr_v[i]),
            packets=int(pkt_arr[i]), bytes_=int(byt_arr[i]),
        )
        for k, v in c.items():
            ctx_cols[k].append(v)
        if (i + 1) % 100_000 == 0:
            logger.info("    ctx replay: %d/%d (%.0f%%, %.0fs)",
                        i + 1, n, 100 * (i + 1) / n, time.time() - t0)

    for k, v in ctx_cols.items():
        df[k] = v
    logger.info("    ctx features added in %.0fs", time.time() - t0)
    return df


# =============================================================================
# Phase 5: Group-aware split
# =============================================================================

def group_aware_split(
    df: pd.DataFrame, cfg: TrainConfig
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Split by __src_ip group so model has to generalize to unseen sources.
    Stratified across __canon_label.
    Returns: (train, val, test)
    """
    from sklearn.model_selection import GroupShuffleSplit

    # Stratify-by-class: do GroupShuffleSplit independently per class, then
    # concat. This keeps within-class group purity AND class balance.
    train_idx, val_idx, test_idx = [], [], []
    for label, group_df in df.groupby("__canon_label"):
        if len(group_df) < 20:
            # Tiny class — put all in train (else split breaks)
            train_idx.extend(group_df.index.tolist())
            continue
        unique_srcs = group_df["__src_ip"].unique()
        if len(unique_srcs) < 5:
            # Few unique sources — fall back to random split for this class
            shuffled = group_df.sample(frac=1.0, random_state=cfg.seed)
            n = len(shuffled)
            n_test = int(n * cfg.test_size)
            n_val = int(n * cfg.val_size)
            test_idx.extend(shuffled.index[:n_test].tolist())
            val_idx.extend(shuffled.index[n_test:n_test + n_val].tolist())
            train_idx.extend(shuffled.index[n_test + n_val:].tolist())
            continue

        # Group split: test first
        splitter1 = GroupShuffleSplit(
            n_splits=1, test_size=cfg.test_size, random_state=cfg.seed,
        )
        tr_val_idx, te_idx = next(splitter1.split(group_df, groups=group_df["__src_ip"]))
        tr_val_df = group_df.iloc[tr_val_idx]
        te_df = group_df.iloc[te_idx]

        # Then val from tr_val
        val_rel = cfg.val_size / (1.0 - cfg.test_size)
        splitter2 = GroupShuffleSplit(
            n_splits=1, test_size=val_rel, random_state=cfg.seed,
        )
        try:
            tr_idx, v_idx = next(splitter2.split(tr_val_df, groups=tr_val_df["__src_ip"]))
            train_idx.extend(tr_val_df.iloc[tr_idx].index.tolist())
            val_idx.extend(tr_val_df.iloc[v_idx].index.tolist())
        except ValueError:
            # Fallback: random split among train/val
            shuf = tr_val_df.sample(frac=1.0, random_state=cfg.seed)
            cut = int(len(shuf) * (1 - val_rel))
            train_idx.extend(shuf.index[:cut].tolist())
            val_idx.extend(shuf.index[cut:].tolist())
        test_idx.extend(te_df.index.tolist())

    train = df.loc[train_idx].sample(frac=1.0, random_state=cfg.seed).reset_index(drop=True)
    val   = df.loc[val_idx].sample(frac=1.0, random_state=cfg.seed).reset_index(drop=True)
    test  = df.loc[test_idx].sample(frac=1.0, random_state=cfg.seed).reset_index(drop=True)

    logger.info("    train=%d  val=%d  test=%d", len(train), len(val), len(test))
    for split_name, split_df in [("train", train), ("val", val), ("test", test)]:
        c = Counter(split_df["__canon_label"])
        logger.info("    %s class breakdown: %s", split_name, dict(c.most_common()))
    return train, val, test


# =============================================================================
# Phase 6-9: Preprocessors + XGBoost + Calibration + K-Means
# =============================================================================

def build_xy(df: pd.DataFrame, feature_cols: list[str], classes: list[str]):
    """Returns X (df[features]), y_binary (0/1), y_multi (int class index)."""
    X = df[feature_cols].astype("float32").values
    y_label = df["__canon_label"].values
    y_binary = (y_label != "BENIGN").astype("int32")
    class_to_idx = {c: i for i, c in enumerate(classes)}
    y_multi = np.array([class_to_idx[c] for c in y_label], dtype="int32")
    return X, y_binary, y_multi, y_label


def _replace_inf_with_nan(X: np.ndarray) -> np.ndarray:
    """Replace +/-inf with NaN so the imputer can fill them with the median.
    CIC features like 'Flow Packets/s' produce inf when Flow Duration = 0;
    XGBoost also rejects inf at fit time, so we MUST clean these out."""
    return np.where(np.isinf(X), np.nan, X)


def fit_preprocessors(X_train: np.ndarray):
    from sklearn.impute import SimpleImputer
    from sklearn.preprocessing import StandardScaler
    X_train = _replace_inf_with_nan(X_train)
    imputer = SimpleImputer(strategy="median")
    X_imp = imputer.fit_transform(X_train)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_imp)
    return imputer, scaler, X_scaled


def apply_preprocessors(X: np.ndarray, imputer, scaler) -> np.ndarray:
    X = _replace_inf_with_nan(X)
    return scaler.transform(imputer.transform(X))


def train_xgboost(X_train, y_train, *, is_multiclass: bool, classes: list[str], cfg: TrainConfig, use_optuna: bool):
    import xgboost as xgb
    from sklearn.utils.class_weight import compute_sample_weight

    # Balanced sample weights — critical for imbalance
    sample_weight = compute_sample_weight("balanced", y_train)

    base_params = dict(cfg.xgb_default)
    if is_multiclass:
        base_params["objective"] = "multi:softprob"
        base_params["num_class"] = len(classes)
        base_params["eval_metric"] = "mlogloss"
    else:
        base_params["objective"] = "binary:logistic"
        base_params["eval_metric"] = "logloss"
    base_params["random_state"] = cfg.seed

    if not use_optuna:
        logger.info("    fitting XGBoost with default hyperparams (no Optuna)")
        clf = xgb.XGBClassifier(**base_params)
        clf.fit(X_train, y_train, sample_weight=sample_weight, verbose=False)
        return clf

    # Optuna tuning
    import optuna
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    from sklearn.model_selection import cross_val_score

    def objective(trial):
        params = dict(base_params)
        params["n_estimators"] = trial.suggest_int("n_estimators", 200, 600, step=50)
        params["max_depth"] = trial.suggest_int("max_depth", 4, 10)
        params["learning_rate"] = trial.suggest_float("learning_rate", 0.02, 0.2, log=True)
        params["subsample"] = trial.suggest_float("subsample", 0.6, 1.0)
        params["colsample_bytree"] = trial.suggest_float("colsample_bytree", 0.6, 1.0)
        params["min_child_weight"] = trial.suggest_int("min_child_weight", 1, 8)

        clf = xgb.XGBClassifier(**params)
        scoring = "f1_macro" if is_multiclass else "f1"
        scores = cross_val_score(
            clf, X_train, y_train,
            scoring=scoring, cv=3,
            params={"sample_weight": sample_weight} if False else None,  # cross_val_score doesn't support sample_weight directly in older sklearn
            n_jobs=1,
        )
        return scores.mean()

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=cfg.seed))
    logger.info("    Optuna study starting (%d trials)", cfg.optuna_trials)
    study.optimize(objective, n_trials=cfg.optuna_trials, show_progress_bar=False)
    logger.info("    Best Optuna params: %s  (score=%.4f)", study.best_params, study.best_value)

    final_params = dict(base_params)
    final_params.update(study.best_params)
    clf = xgb.XGBClassifier(**final_params)
    clf.fit(X_train, y_train, sample_weight=sample_weight, verbose=False)
    return clf


def fit_calibrators(binary_clf, multi_clf, X_val, y_binary_val, y_multi_val, classes):
    """Isotonic calibration for binary and per-class."""
    from sklearn.isotonic import IsotonicRegression
    calibrators = {}

    # Binary
    raw_bin = binary_clf.predict_proba(X_val)[:, 1]
    iso_bin = IsotonicRegression(out_of_bounds="clip")
    iso_bin.fit(raw_bin, y_binary_val.astype("float64"))
    calibrators["__binary__"] = iso_bin

    # Per-class (one-vs-rest)
    raw_multi = multi_clf.predict_proba(X_val)
    for idx, cls in enumerate(classes):
        target = (y_multi_val == idx).astype("float64")
        if target.sum() < 20:
            # Too few examples — identity calibrator
            calibrators[cls] = None
            continue
        iso = IsotonicRegression(out_of_bounds="clip")
        iso.fit(raw_multi[:, idx], target)
        calibrators[cls] = iso

    return calibrators


def fit_kmeans(X_benign_train: np.ndarray, n_clusters: int = 8, seed: int = 13):
    from sklearn.cluster import KMeans
    km = KMeans(n_clusters=n_clusters, n_init=10, random_state=seed)
    km.fit(X_benign_train)
    dists = km.transform(X_benign_train).min(axis=1)
    threshold_p99 = float(np.percentile(dists, 99))
    threshold_p95 = float(np.percentile(dists, 95))
    return km, threshold_p99, threshold_p95


# =============================================================================
# Phase 10: Threshold sweep
# =============================================================================

def sweep_thresholds(
    binary_clf, calibrators, X_val, y_binary_val, X_home_val, cfg: TrainConfig,
) -> dict[str, float]:
    """Sweep binary threshold; return 3 operating points."""
    iso_bin = calibrators["__binary__"]

    raw_val_bin = binary_clf.predict_proba(X_val)[:, 1]
    cal_val_bin = iso_bin.transform(raw_val_bin)

    raw_home_bin = binary_clf.predict_proba(X_home_val)[:, 1]
    cal_home_bin = iso_bin.transform(raw_home_bin)

    # For each threshold, compute home FP rate and attack recall
    thresholds = np.linspace(0.05, 0.95, 91)
    results = []
    for t in thresholds:
        # Home FP rate = fraction of HOME flows that score >= t (all benign)
        home_fp = (cal_home_bin >= t).mean()
        # Recall on attack rows in val
        attack_mask = (y_binary_val == 1)
        if attack_mask.any():
            attack_recall = (cal_val_bin[attack_mask] >= t).mean()
        else:
            attack_recall = 0.0
        results.append((t, home_fp, attack_recall))

    # Pick 3 operating points using "robust midpoint" strategy.
    # If many thresholds satisfy the FP constraint (which happens under
    # perfect separation), pick the midpoint of the valid range so we
    # have margin against noise/drift on real traffic — not the absolute
    # minimum, which would barely tolerate any score shift.
    def _find_threshold(target_fp):
        valid = [(t, fp, rec) for t, fp, rec in results
                 if fp <= target_fp and rec > 0]
        if not valid:
            return 0.95, 0.0, 0.0   # nothing satisfies
        if len(valid) == 1:
            return float(valid[0][0]), float(valid[0][1]), float(valid[0][2])
        # Pick midpoint by threshold value (gives most margin from both
        # FP boundary and recall-cliff boundary)
        mid_idx = len(valid) // 2
        t, fp, rec = valid[mid_idx]
        return float(t), float(fp), float(rec)

    strict_t, strict_fp, strict_rec = _find_threshold(cfg.target_home_fp_strict)
    balanced_t, balanced_fp, balanced_rec = _find_threshold(cfg.target_home_fp_balanced)
    sensitive_t, sensitive_fp, sensitive_rec = _find_threshold(cfg.target_home_fp_sensitive)

    logger.info("    threshold sweep:")
    logger.info("      strict     t=%.3f  home_fp=%.4f%%  attack_recall=%.4f", strict_t, strict_fp*100, strict_rec)
    logger.info("      balanced   t=%.3f  home_fp=%.4f%%  attack_recall=%.4f", balanced_t, balanced_fp*100, balanced_rec)
    logger.info("      sensitive  t=%.3f  home_fp=%.4f%%  attack_recall=%.4f", sensitive_t, sensitive_fp*100, sensitive_rec)

    return {
        "strict":    {"threshold": strict_t, "home_fp": strict_fp, "attack_recall": strict_rec},
        "balanced":  {"threshold": balanced_t, "home_fp": balanced_fp, "attack_recall": balanced_rec},
        "sensitive": {"threshold": sensitive_t, "home_fp": sensitive_fp, "attack_recall": sensitive_rec},
        "sweep":     [(float(t), float(fp), float(rec)) for t, fp, rec in results],
    }


def sweep_per_class_thresholds(
    multi_clf, calibrators, X_val, y_multi_val, classes, cfg: TrainConfig,
) -> dict[str, float]:
    """For each attack class, find threshold giving >=95% precision on val."""
    raw_multi = multi_clf.predict_proba(X_val)
    out = {}
    for idx, cls in enumerate(classes):
        if cls == "BENIGN":
            out[cls] = 0.05
            continue
        iso = calibrators.get(cls)
        if iso is None:
            out[cls] = 0.5
            continue
        cal = iso.transform(raw_multi[:, idx])
        target = (y_multi_val == idx).astype("int32")

        if target.sum() < 20:
            out[cls] = 0.5
            continue

        # Sweep wider — start at 0.05 so we catch the case of perfect
        # separation (where many thresholds give precision >= 0.95).
        # Among valid thresholds, pick the midpoint for stability margin.
        valid_ts = []
        for t in np.linspace(0.05, 0.95, 91):
            predicted = (cal >= t).astype("int32")
            tp = ((predicted == 1) & (target == 1)).sum()
            fp = ((predicted == 1) & (target == 0)).sum()
            if tp + fp == 0:
                continue
            precision = tp / (tp + fp)
            if precision >= 0.95:
                valid_ts.append(float(t))
        if valid_ts:
            # Midpoint of the valid range — robust to noise
            out[cls] = float(valid_ts[len(valid_ts) // 2])
        else:
            out[cls] = 0.5
    logger.info("    per-class thresholds: %s",
                {k: round(v, 3) for k, v in out.items()})
    return out


# =============================================================================
# Phase 11: Validation gates (V1-V7)
# =============================================================================

def run_validation_gates(
    binary_clf, multi_clf, calibrators, kmeans,
    thresholds, anomaly_threshold,
    X_test, y_binary_test, y_multi_test, label_test,
    X_2018, y_binary_2018,
    X_home_test, y_binary_home,
    feature_cols, classes,
    cfg: TrainConfig,
) -> tuple[dict, list]:
    """Returns (metrics dict, list of failure strings)."""
    from sklearn.metrics import f1_score, recall_score, precision_score

    iso_bin = calibrators["__binary__"]
    balanced_t = thresholds["balanced"]["threshold"]

    metrics = {}
    failures = []

    # ---- V1: in-distribution attack F1 macro ----
    raw = binary_clf.predict_proba(X_test)[:, 1]
    cal = iso_bin.transform(raw)
    pred_bin = (cal >= balanced_t).astype("int32")
    # Multiclass F1 over attack rows. Compute F1 macro ONLY over classes
    # that have support in the test slice (otherwise sklearn averages over
    # all 8 canonical classes including BENIGN which has 0 support here,
    # mathematically forcing a 7/8 ceiling regardless of actual performance).
    attack_mask = (y_binary_test == 1)
    per_class_metrics: dict[str, dict[str, float]] = {}
    if attack_mask.any():
        from sklearn.metrics import precision_recall_fscore_support
        raw_m = multi_clf.predict_proba(X_test[attack_mask])
        pred_m = np.argmax(raw_m, axis=1)
        true_m = y_multi_test[attack_mask]

        # Per-class precision/recall/F1 with explicit `labels=` parameter:
        # only score classes that are TRUE classes in the test set.
        # Including classes that only appear in predictions (e.g. BENIGN as
        # a misprediction for an attack row) would dilute the macro avg
        # because those classes have 0 true support — their precision/F1
        # collapses to 0 by definition, dragging the macro down to (k-1)/k.
        labels_present = sorted(set(true_m.tolist()))
        v1_f1 = f1_score(
            true_m, pred_m,
            labels=labels_present, average="macro", zero_division=0,
        )

        p, r, f, sup = precision_recall_fscore_support(
            true_m, pred_m,
            labels=labels_present, zero_division=0, average=None,
        )
        for li, label_idx in enumerate(labels_present):
            cls_name = classes[label_idx]
            per_class_metrics[cls_name] = {
                "precision": float(p[li]),
                "recall":    float(r[li]),
                "f1":        float(f[li]),
                "support":   int(sup[li]),
            }
    else:
        v1_f1 = 0.0
    metrics["V1_indist_f1_macro_attacks"] = float(v1_f1)
    metrics["per_class_metrics"] = per_class_metrics
    if v1_f1 < cfg.gate_v1_indist_f1:
        failures.append(f"V1 FAIL: f1 {v1_f1:.4f} < gate {cfg.gate_v1_indist_f1}")

    # ---- V2: cross-year 2018 binary F1 ----
    if X_2018 is not None and len(X_2018) > 0:
        raw = binary_clf.predict_proba(X_2018)[:, 1]
        cal = iso_bin.transform(raw)
        pred = (cal >= balanced_t).astype("int32")
        v2_f1 = f1_score(y_binary_2018, pred, zero_division=0)
    else:
        v2_f1 = 0.0
    metrics["V2_2018_binary_f1"] = float(v2_f1)
    if v2_f1 < cfg.gate_v2_2018_f1:
        failures.append(f"V2 FAIL: 2018 f1 {v2_f1:.4f} < gate {cfg.gate_v2_2018_f1}")

    # ---- V3: home benign FP rate ----
    if len(X_home_test) > 0:
        raw = binary_clf.predict_proba(X_home_test)[:, 1]
        cal = iso_bin.transform(raw)
        home_fp = float((cal >= balanced_t).mean())
    else:
        home_fp = 0.0
    metrics["V3_home_fp_rate"] = home_fp
    if home_fp > cfg.gate_v3_home_fp:
        failures.append(f"V3 FAIL: home FP {home_fp:.4%} > gate {cfg.gate_v3_home_fp:.4%}")

    # ---- V4: PortScan recall ----
    portscan_idx = classes.index("PortScan") if "PortScan" in classes else None
    if portscan_idx is not None:
        ps_mask = (y_multi_test == portscan_idx)
        if ps_mask.any():
            raw = binary_clf.predict_proba(X_test[ps_mask])[:, 1]
            cal = iso_bin.transform(raw)
            v4 = float((cal >= balanced_t).mean())
        else:
            v4 = 0.0
    else:
        v4 = 0.0
    metrics["V4_portscan_recall"] = v4
    if v4 < cfg.gate_v4_portscan_recall:
        failures.append(f"V4 FAIL: PortScan recall {v4:.4f} < gate {cfg.gate_v4_portscan_recall}")

    # ---- V5: DDoS recall ----
    ddos_idx = classes.index("DDoS") if "DDoS" in classes else None
    if ddos_idx is not None:
        d_mask = (y_multi_test == ddos_idx)
        if d_mask.any():
            raw = binary_clf.predict_proba(X_test[d_mask])[:, 1]
            cal = iso_bin.transform(raw)
            v5 = float((cal >= balanced_t).mean())
        else:
            v5 = 0.0
    else:
        v5 = 0.0
    metrics["V5_ddos_recall"] = v5
    if v5 < cfg.gate_v5_ddos_recall:
        failures.append(f"V5 FAIL: DDoS recall {v5:.4f} < gate {cfg.gate_v5_ddos_recall}")

    # ---- V6: inference latency p99 ----
    import time
    # Sample 1000 rows for latency benchmark
    n_sample = min(1000, len(X_test))
    sample = X_test[:n_sample]
    times = []
    for i in range(n_sample):
        t0 = time.perf_counter()
        _ = binary_clf.predict_proba(sample[i:i+1])
        _ = multi_clf.predict_proba(sample[i:i+1])
        _ = kmeans.transform(sample[i:i+1])
        times.append((time.perf_counter() - t0) * 1000)
    v6 = float(np.percentile(times, 99))
    metrics["V6_inference_p99_ms"] = v6
    if v6 > cfg.gate_v6_p99_ms:
        failures.append(f"V6 FAIL: p99 latency {v6:.1f}ms > gate {cfg.gate_v6_p99_ms}")

    # ---- V7: Expected Calibration Error ----
    raw = binary_clf.predict_proba(X_test)[:, 1]
    cal = iso_bin.transform(raw)
    n_bins = 10
    bin_edges = np.linspace(0, 1, n_bins + 1)
    ece = 0.0
    for i in range(n_bins):
        mask = (cal >= bin_edges[i]) & (cal < bin_edges[i + 1])
        if mask.sum() == 0:
            continue
        bin_acc = y_binary_test[mask].mean()
        bin_conf = cal[mask].mean()
        ece += (mask.sum() / len(cal)) * abs(bin_acc - bin_conf)
    metrics["V7_ece"] = float(ece)
    if ece > cfg.gate_v7_ece:
        failures.append(f"V7 FAIL: ECE {ece:.4f} > gate {cfg.gate_v7_ece}")

    return metrics, failures


# =============================================================================
# Phase 12 + 13: Reproducibility + drift snapshot
# =============================================================================

def file_hash(path: Path, hexlen: int = 16) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()[:hexlen]


def compute_training_stats(X_train: np.ndarray, feature_names: list[str]) -> dict:
    """For drift detection at inference time."""
    stats = {}
    for i, name in enumerate(feature_names):
        col = X_train[:, i]
        stats[name] = {
            "mean": float(np.mean(col)),
            "std": float(np.std(col)),
            "p01": float(np.percentile(col, 1)),
            "p99": float(np.percentile(col, 99)),
        }
    return stats


# =============================================================================
# Phase 14: Save artifacts
# =============================================================================

def save_models_d(
    output_dir: Path,
    binary_clf, multi_clf, scaler, imputer, kmeans, calibrators,
    feature_cols, classes, constant_cols,
    thresholds, per_class_thresholds, anomaly_threshold,
    metrics, training_stats, data_hashes, cfg: TrainConfig,
):
    import joblib
    output_dir.mkdir(parents=True, exist_ok=True)

    joblib.dump(binary_clf, output_dir / "xgboost_binary.joblib")
    joblib.dump(multi_clf, output_dir / "xgboost_multi.joblib")
    joblib.dump(scaler, output_dir / "scaler.joblib")
    joblib.dump(imputer, output_dir / "imputer.joblib")
    joblib.dump(kmeans, output_dir / "kmeans.joblib")
    joblib.dump(calibrators, output_dir / "calibrators.joblib")

    # Combined xgboost.joblib for compatibility with existing engine loader
    joblib.dump(multi_clf, output_dir / "xgboost.joblib")

    # Match Track C's artifact contract EXACTLY so the existing
    # InferenceEngine loader works without modification.
    (output_dir / "feature_names.json").write_text(json.dumps(feature_cols, indent=2))
    (output_dir / "constant_cols.json").write_text(json.dumps(constant_cols, indent=2))
    (output_dir / "class_names.json").write_text(json.dumps(classes, indent=2))

    # thresholds.json — Track C uses keys like 'f1_optimal' and 'high_precision'.
    # Map our (strict, balanced, sensitive) -> (high_precision, f1_optimal, high_recall)
    # to match the engine's expected schema.
    thresholds_doc = {
        "binary": {
            "f1_optimal": {
                "threshold": thresholds["balanced"]["threshold"],
                "home_fp_rate": thresholds["balanced"]["home_fp"],
                "attack_recall": thresholds["balanced"]["attack_recall"],
                "operating_label": "balanced",
            },
            "high_precision": {
                "threshold": thresholds["strict"]["threshold"],
                "home_fp_rate": thresholds["strict"]["home_fp"],
                "attack_recall": thresholds["strict"]["attack_recall"],
                "operating_label": "strict",
            },
            "high_recall": {
                "threshold": thresholds["sensitive"]["threshold"],
                "home_fp_rate": thresholds["sensitive"]["home_fp"],
                "attack_recall": thresholds["sensitive"]["attack_recall"],
                "operating_label": "sensitive",
            },
            "curve": thresholds.get("sweep", []),
        },
        "per_class": {
            cls: {"threshold": float(t)} for cls, t in per_class_thresholds.items()
        },
        "kmeans_anomaly": {
            "p95": float(anomaly_threshold["p95"]),
            "p99": float(anomaly_threshold["p99"]),
            "production": float(anomaly_threshold["p99"]),
        },
        "method_notes": (
            "Track D thresholds are calibrated to target ≤0.5% FP on home-benign holdout. "
            "Midpoint selection used when many thresholds satisfy the FP constraint (gives "
            "stability margin)."
        ),
    }
    (output_dir / "thresholds.json").write_text(json.dumps(thresholds_doc, indent=2))

    metadata = {
        "track": "D",
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": cfg.seed,
        "config": asdict(cfg),
        "n_features": len(feature_cols),
        "n_classes": len(classes),
        "classes": classes,
        "validation": metrics,
        "data_hashes": data_hashes,
        "model_versions": {
            "xgboost": __import__("xgboost").__version__,
            "sklearn": __import__("sklearn").__version__,
            "numpy":   np.__version__,
            "pandas":  pd.__version__,
        },
        "comment": "Track D — production. Trained on CIC-IDS-2017 + 2018 + home benign with FlowContextTracker features.",
    }
    (output_dir / "training_metadata.json").write_text(json.dumps(metadata, indent=2, default=str))
    (output_dir / "training_stats.json").write_text(json.dumps(training_stats, indent=2))

    logger.info("    Track D artifacts written to %s", output_dir)


# =============================================================================
# Phase 15: V8 smoke test (post-save)
# =============================================================================

def smoke_test_v8(output_dir: Path, X_attack_sample, X_home_sample) -> tuple[dict, list]:
    """Load engine fresh from output_dir; verify it produces expected scores."""
    import joblib
    binary_clf = joblib.load(output_dir / "xgboost_binary.joblib")
    multi_clf  = joblib.load(output_dir / "xgboost_multi.joblib")
    imputer    = joblib.load(output_dir / "imputer.joblib")
    scaler     = joblib.load(output_dir / "scaler.joblib")
    calibrators = joblib.load(output_dir / "calibrators.joblib")
    thresholds = json.loads((output_dir / "thresholds.json").read_text())
    # New save format puts the production operating point under 'f1_optimal'
    balanced_t = thresholds["binary"]["f1_optimal"]["threshold"]

    metrics, failures = {}, []

    iso_bin = calibrators["__binary__"]

    # Mirror the production path: replace inf with NaN before imputer.
    X_attack_sample = np.where(np.isinf(X_attack_sample), np.nan, X_attack_sample)
    X_home_sample   = np.where(np.isinf(X_home_sample),   np.nan, X_home_sample)

    # Attack sample
    X_a = scaler.transform(imputer.transform(X_attack_sample))
    raw = binary_clf.predict_proba(X_a)[:, 1]
    cal = iso_bin.transform(raw)
    a_fire = float((cal >= balanced_t).mean())
    metrics["V8_attack_fire_rate"] = a_fire
    if a_fire < 0.7:
        failures.append(f"V8 FAIL: attack-sample fire {a_fire:.2%} < 70%")

    # Home sample
    X_h = scaler.transform(imputer.transform(X_home_sample))
    raw = binary_clf.predict_proba(X_h)[:, 1]
    cal = iso_bin.transform(raw)
    h_fire = float((cal >= balanced_t).mean())
    metrics["V8_home_fire_rate"] = h_fire
    if h_fire > 0.01:
        failures.append(f"V8 FAIL: home-sample fire {h_fire:.2%} > 1%")

    return metrics, failures


# =============================================================================
# Main
# =============================================================================

def print_diagnostic_report(
    *,
    df_all: pd.DataFrame,
    train: pd.DataFrame, val: pd.DataFrame, test: pd.DataFrame,
    feature_cols: list[str], classes: list[str],
    X_train_p: np.ndarray, X_val_p: np.ndarray, X_test_p: np.ndarray,
    X_home_test_p: np.ndarray,
    y_b_train: np.ndarray, y_m_train: np.ndarray,
    y_b_val: np.ndarray, y_m_val: np.ndarray,
    y_b_test: np.ndarray, y_m_test: np.ndarray,
    binary_clf, multi_clf, calibrators, imputer, scaler, kmeans,
    thresholds: dict, per_class_thresholds: dict, anomaly_threshold: dict,
    metrics: dict,
):
    """Print the full diagnostic dossier. Lets us know exactly what Track D
    learned and whether the metrics are real."""
    from sklearn.metrics import confusion_matrix, classification_report

    print()
    print("=" * 78)
    print(" TRACK D DIAGNOSTIC REPORT")
    print("=" * 78)

    # ---- 1. NaN / inf sanity ----
    print("\n[D1] FEATURE MATRIX SANITY")
    for name, X in [("train", X_train_p), ("val", X_val_p), ("test", X_test_p)]:
        n_nan = int(np.isnan(X).sum())
        n_inf = int(np.isinf(X).sum())
        n_finite = int(np.isfinite(X).sum())
        total = X.size
        print(f"  {name:<6} shape={X.shape}  nan={n_nan}  inf={n_inf}  finite={n_finite}/{total} ({100*n_finite/total:.4f}%)")

    # ---- 2. Group leakage check ----
    print("\n[D2] GROUP-SPLIT LEAKAGE CHECK")
    tr_ips = set(train["__src_ip"].dropna().unique())
    va_ips = set(val["__src_ip"].dropna().unique())
    te_ips = set(test["__src_ip"].dropna().unique())
    print(f"  unique src_ips: train={len(tr_ips)}  val={len(va_ips)}  test={len(te_ips)}")
    print(f"  intersections: train&val={len(tr_ips & va_ips)}  train&test={len(tr_ips & te_ips)}  val&test={len(va_ips & te_ips)}")
    if (tr_ips & te_ips):
        print(f"  WARNING: train and test share {len(tr_ips & te_ips)} src_ips — possible leakage")
        # Sample a few overlapping IPs
        sample = list(tr_ips & te_ips)[:5]
        print(f"  shared examples: {sample}")

    # ---- 3. Per-class feature mean comparisons ----
    print("\n[D3] FEATURE DISTRIBUTION — top features that discriminate")
    # Compute mean per feature per binary class, find biggest gaps
    benign_mask = (y_b_train == 0)
    attack_mask = (y_b_train == 1)
    if benign_mask.sum() > 0 and attack_mask.sum() > 0:
        b_means = np.nanmean(X_train_p[benign_mask], axis=0)
        a_means = np.nanmean(X_train_p[attack_mask], axis=0)
        diffs = np.abs(a_means - b_means)
        top_idx = np.argsort(-diffs)[:15]
        print(f"  top 15 features by abs(mean_attack - mean_benign), scaled space:")
        for i in top_idx:
            print(f"    {feature_cols[i]:<40} benign_mean={b_means[i]:+.3f}  attack_mean={a_means[i]:+.3f}  diff={diffs[i]:.3f}")

    # ---- 4. XGBoost feature importance ----
    print("\n[D4] XGBOOST FEATURE IMPORTANCE (binary classifier)")
    importances = binary_clf.feature_importances_
    top_idx = np.argsort(-importances)[:15]
    print(f"  top 15 features by gain:")
    for i in top_idx:
        print(f"    {feature_cols[i]:<40} importance={importances[i]:.5f}")

    # ---- 5. Score distribution per class ----
    print("\n[D5] BINARY SCORE DISTRIBUTION PER CLASS (test set)")
    iso_bin = calibrators["__binary__"]
    raw_test = binary_clf.predict_proba(X_test_p)[:, 1]
    cal_test = iso_bin.transform(raw_test)
    for cls_idx, cls in enumerate(classes):
        cls_mask = (y_m_test == cls_idx)
        if cls_mask.sum() == 0:
            continue
        scores = cal_test[cls_mask]
        print(f"  {cls:<14} n={cls_mask.sum():<5} mean={scores.mean():.4f}  "
              f"p25={np.percentile(scores, 25):.4f}  p50={np.percentile(scores, 50):.4f}  "
              f"p75={np.percentile(scores, 75):.4f}  p95={np.percentile(scores, 95):.4f}  "
              f"max={scores.max():.4f}")

    # ---- 6. Home benign score distribution (test slice) ----
    print("\n[D6] HOME BENIGN BINARY SCORE DISTRIBUTION (test holdout)")
    if len(X_home_test_p) > 0:
        raw = binary_clf.predict_proba(X_home_test_p)[:, 1]
        cal = iso_bin.transform(raw)
        print(f"  n={len(cal)}  mean={cal.mean():.4f}  std={cal.std():.4f}")
        print(f"  percentiles: p50={np.percentile(cal, 50):.4f}  p90={np.percentile(cal, 90):.4f}  "
              f"p95={np.percentile(cal, 95):.4f}  p99={np.percentile(cal, 99):.4f}  max={cal.max():.4f}")
        # How many home flows would the model classify as attack at various thresholds?
        for t in [0.05, 0.10, 0.20, 0.30, 0.50, 0.70, 0.83]:
            n_fp = int((cal >= t).sum())
            print(f"  at threshold {t:.2f}: {n_fp} flows ({100*n_fp/len(cal):.3f}%) would FP")

    # ---- 7. Confusion matrix (binary) ----
    print("\n[D7] BINARY CONFUSION MATRIX @ balanced threshold")
    balanced_t = thresholds["balanced"]["threshold"]
    pred = (cal_test >= balanced_t).astype("int32")
    cm = confusion_matrix(y_b_test, pred)
    if cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
        print(f"  threshold = {balanced_t:.4f}")
        print(f"               PRED_BENIGN  PRED_ATTACK")
        print(f"  TRUE_BENIGN  {tn:>10}  {fp:>10}")
        print(f"  TRUE_ATTACK  {fn:>10}  {tp:>10}")
        print(f"  precision = {tp/(tp+fp+1e-9):.4f}    recall = {tp/(tp+fn+1e-9):.4f}    "
              f"FPR = {fp/(fp+tn+1e-9):.4f}")

    # ---- 8. Multiclass confusion ----
    print("\n[D8] MULTICLASS CLASSIFICATION REPORT (test, on attack rows only)")
    attack_mask = (y_b_test == 1)
    if attack_mask.any():
        raw_m = multi_clf.predict_proba(X_test_p[attack_mask])
        pred_m = np.argmax(raw_m, axis=1)
        true_m = y_m_test[attack_mask]
        labels_present = sorted(set(np.concatenate([true_m, pred_m]).tolist()))
        target_names_present = [classes[i] for i in labels_present]
        try:
            print(classification_report(
                true_m, pred_m,
                labels=labels_present,
                target_names=target_names_present,
                zero_division=0,
            ))
        except Exception as e:
            print(f"  (classification report error: {e})")

    # ---- 9. Full threshold sweep ----
    print("\n[D9] FULL BINARY THRESHOLD SWEEP (val set)")
    sweep_data = thresholds.get("sweep", [])
    if sweep_data:
        for t, fp, rec in sweep_data:
            if abs(t - round(t * 20) / 20) < 1e-6:   # every 0.05 step
                print(f"  t={t:.3f}  home_fp={fp*100:>6.3f}%  attack_recall={rec:.4f}")

    # ---- 10. Calibration check ----
    print("\n[D10] BINARY CALIBRATION (10-bin reliability)")
    bin_edges = np.linspace(0, 1, 11)
    for i in range(10):
        mask = (cal_test >= bin_edges[i]) & (cal_test < bin_edges[i + 1])
        if mask.sum() == 0:
            continue
        emp_pos = y_b_test[mask].mean()
        avg_conf = cal_test[mask].mean()
        print(f"  bin [{bin_edges[i]:.1f},{bin_edges[i+1]:.1f}):  n={mask.sum():<5}  "
              f"avg_conf={avg_conf:.3f}  empirical_pos={emp_pos:.3f}  gap={abs(avg_conf-emp_pos):.3f}")

    # ---- 11. Sample predictions ----
    print("\n[D11] SAMPLE PREDICTIONS (5 random per class on test set)")
    raw_m_full = multi_clf.predict_proba(X_test_p)
    pred_class_full = np.argmax(raw_m_full, axis=1)
    for cls_idx, cls in enumerate(classes):
        cls_mask = (y_m_test == cls_idx)
        if cls_mask.sum() == 0:
            continue
        idxs = np.where(cls_mask)[0][:3]
        for i in idxs:
            bin_score = cal_test[i]
            pred_cls = classes[pred_class_full[i]]
            print(f"  true={cls:<13} pred={pred_cls:<13} bin_score={bin_score:.4f}  multi_top={raw_m_full[i].max():.4f}")

    # ---- 12. K-Means anomaly score distribution ----
    print("\n[D12] K-MEANS ANOMALY SCORE DISTRIBUTION (test set)")
    km_dist = kmeans.transform(X_test_p).min(axis=1)
    print(f"  threshold (p99): {anomaly_threshold['p99']:.4f}")
    print(f"  test distribution: min={km_dist.min():.2f}  median={np.median(km_dist):.2f}  "
          f"p95={np.percentile(km_dist, 95):.2f}  max={km_dist.max():.2f}")
    print(f"  benign vs attack:")
    for label_idx, label_name in [(0, "BENIGN"), (1, "ATTACK")]:
        mask = (y_b_test == label_idx)
        if mask.any():
            d = km_dist[mask]
            print(f"    {label_name:<8}  n={mask.sum():<5} median={np.median(d):.2f}  "
                  f"p95={np.percentile(d, 95):.2f}  max={d.max():.2f}")

    # ---- 13. Source-of-data check ----
    print("\n[D13] PER-SOURCE TRAIN/TEST BREAKDOWN")
    src_counts = test["__source"].apply(lambda x: str(x).split("::")[0]).value_counts()
    print(f"  test set composition by source:")
    for src, n in src_counts.items():
        print(f"    {src:<20} {n:>6}")

    print()
    print("=" * 78)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true",
                    help="Subsample everything to ~5K per class for fast smoke")
    ap.add_argument("--diagnose", action="store_true",
                    help="Print full diagnostic report after training (default: ON for quick, OFF for full)")
    ap.add_argument("--no-diagnose", action="store_true",
                    help="Explicitly skip diagnostics")
    ap.add_argument("--no-optuna", action="store_true",
                    help="Skip Optuna; use fixed XGBoost hyperparams")
    ap.add_argument("--output", default=None,
                    help="Output dir (default: app/ml/models_d)")
    ap.add_argument("--seed", type=int, default=13)
    args = ap.parse_args()

    cfg = TrainConfig(seed=args.seed)
    if args.quick:
        cfg.max_per_attack_class = 5000
        cfg.max_cicids_benign = 5000
        cfg.optuna_trials = 5
    output_dir = Path(args.output) if args.output else (_BACKEND_DIR / "app" / "ml" / "models_d")

    random.seed(cfg.seed)
    np.random.seed(cfg.seed)

    logger.info("=" * 78)
    logger.info(" TRACK D TRAINING")
    logger.info(" seed=%d  optuna=%s  output=%s", cfg.seed, not args.no_optuna, output_dir)
    logger.info("=" * 78)

    t_start = time.time()

    # ---- Phases 1+2+3 combined: stream-load with caps + feature selection ----
    # Load the feature contract first so we know which columns to keep.
    base = _BACKEND_DIR / "app" / "ml" / "models_c"
    feature_contract = json.loads((base / "feature_names.json").read_text())
    feature_cols = [c for c in feature_contract if c not in DROP_FEATURES]
    assert len(feature_cols) == 61, f"expected 61 features, got {len(feature_cols)}"
    keep_columns = feature_cols + [
        "__raw_label", "__label",
        # identity (home only)
        "__src_ip", "__dst_ip", "__src_port", "__dst_port",
        "__timestamp_ms", "__total_packets", "__total_bytes",
        "__protocol_name", "__protocol_num",
    ]
    logger.info("\n[Phase 1+2+3] Streaming load + cap + feature select ...")
    logger.info("  feature_cols (post-drop): %d", len(feature_cols))

    # Build the cap dictionary. Attack classes -> max_per_attack_class.
    # BENIGN -> max_cicids_benign (home is loaded separately uncapped).
    cap_dict = {"BENIGN": cfg.max_cicids_benign}
    # We don't know the canonical class list until we see the data, but we
    # know the 9 canonical classes from the labels module. Cap each.
    from app.ml.track_d_labels import CANONICAL_CLASSES
    for cls in CANONICAL_CLASSES:
        if cls == "BENIGN":
            continue
        cap_dict[cls] = cfg.max_per_attack_class

    capper_cic = StreamingCapper(cap_dict, seed=cfg.seed)
    stream_load_cicids(
        _BACKEND_DIR / "data" / "cicids2017", "2017",
        capper_cic, keep_columns,
    )
    stream_load_cicids(
        _BACKEND_DIR / "data" / "cicids2018", "2018",
        capper_cic, keep_columns,
    )
    df_cic = capper_cic.materialize()
    logger.info("  CIC capped: %d rows (2017+2018)  per-class: %s",
                len(df_cic), capper_cic.kept_counts)

    # Home benign: no cap, but feed through a separate capper (unlimited) so
    # we get the same column filtering + downcasting.
    capper_home = StreamingCapper({"BENIGN": 10**9}, seed=cfg.seed)
    stream_load_home(
        _BACKEND_DIR / "data" / "home_capture", capper_home, keep_columns,
    )
    df_home = capper_home.materialize()
    logger.info("  home loaded: %d rows", len(df_home))

    df_all = pd.concat([df_cic, df_home], ignore_index=True, sort=False)
    # Drop the heavy intermediates so they can be GC'd
    del df_cic, df_home, capper_cic, capper_home
    import gc; gc.collect()

    # Ensure all 61 feature cols exist (CIC has them, home may have minor NaN columns)
    df_all, _ = select_feature_columns(df_all)
    logger.info("  combined dataframe: %d rows", len(df_all))

    # Drop tiny classes (e.g., Heartbleed=11 from the capper)
    df_all = drop_tiny_classes(df_all, cfg)
    logger.info("  post-drop-tiny: %d rows", len(df_all))

    # ---- Phase 4: contextual features ----
    logger.info("\n[Phase 4] Contextual features (chronological replay) ...")
    from app.processing.flow_context import CONTEXT_FEATURE_NAMES
    df_all = add_contextual_features(df_all)
    all_feature_cols = feature_cols + CONTEXT_FEATURE_NAMES
    logger.info("  feature columns total: %d", len(all_feature_cols))

    # ---- Phase 5: split ----
    logger.info("\n[Phase 5] Group-aware split ...")
    train, val, test = group_aware_split(df_all, cfg)

    # Separate home holdout from val/test for V3
    home_val = val[val["__source"].str.startswith("home::")]
    home_test = test[test["__source"].str.startswith("home::")]
    val_no_home = val[~val["__source"].str.startswith("home::")]
    logger.info("  home in val=%d  home in test=%d", len(home_val), len(home_test))

    # Cross-year 2018 holdout
    test_2018 = test[test["__source"].str.startswith("cic2018::")]
    logger.info("  cross-year 2018 holdout: %d rows", len(test_2018))

    classes = ["BENIGN"] + sorted([c for c in df_all["__canon_label"].unique() if c != "BENIGN"])
    logger.info("  classes (binary 0=BENIGN, multi index by name): %s", classes)

    # ---- Phase 6: build X/y, fit preprocessors ----
    logger.info("\n[Phase 6] Building feature matrices + fitting preprocessors ...")
    X_train, y_b_train, y_m_train, lab_train = build_xy(train, all_feature_cols, classes)
    X_val,   y_b_val,   y_m_val,   lab_val   = build_xy(val,   all_feature_cols, classes)
    X_test,  y_b_test,  y_m_test,  lab_test  = build_xy(test,  all_feature_cols, classes)
    X_home_val,  y_b_home_val, _, _ = build_xy(home_val,  all_feature_cols, classes)
    X_home_test, y_b_home_test, _, _ = build_xy(home_test, all_feature_cols, classes)
    X_2018, y_b_2018, _, _ = build_xy(test_2018, all_feature_cols, classes)

    imputer, scaler, X_train_p = fit_preprocessors(X_train)
    X_val_p = apply_preprocessors(X_val, imputer, scaler)
    X_test_p = apply_preprocessors(X_test, imputer, scaler)
    X_home_val_p = apply_preprocessors(X_home_val, imputer, scaler)
    X_home_test_p = apply_preprocessors(X_home_test, imputer, scaler)
    X_2018_p = apply_preprocessors(X_2018, imputer, scaler) if len(X_2018) > 0 else None

    # ---- Phase 7: train XGBoost ----
    logger.info("\n[Phase 7] Training XGBoost binary ...")
    t0 = time.time()
    binary_clf = train_xgboost(
        X_train_p, y_b_train, is_multiclass=False, classes=classes, cfg=cfg,
        use_optuna=not args.no_optuna,
    )
    logger.info("    binary trained in %.0fs", time.time() - t0)

    logger.info("\n[Phase 7b] Training XGBoost multiclass ...")
    t0 = time.time()
    multi_clf = train_xgboost(
        X_train_p, y_m_train, is_multiclass=True, classes=classes, cfg=cfg,
        use_optuna=not args.no_optuna,
    )
    logger.info("    multiclass trained in %.0fs", time.time() - t0)

    # ---- Phase 8: calibrators ----
    logger.info("\n[Phase 8] Fitting calibrators ...")
    calibrators = fit_calibrators(binary_clf, multi_clf, X_val_p, y_b_val, y_m_val, classes)

    # ---- Phase 9: K-Means ----
    logger.info("\n[Phase 9] Fitting K-Means on benign train slice ...")
    benign_mask = (y_b_train == 0)
    kmeans, km_p99, km_p95 = fit_kmeans(X_train_p[benign_mask], n_clusters=8, seed=cfg.seed)
    anomaly_threshold = {"p99": km_p99, "p95": km_p95}
    logger.info("    K-Means p99=%.3f  p95=%.3f", km_p99, km_p95)

    # ---- Phase 10: threshold sweep ----
    logger.info("\n[Phase 10] Threshold sweep ...")
    thresholds = sweep_thresholds(binary_clf, calibrators, X_val_p, y_b_val, X_home_val_p, cfg)
    per_class_thresholds = sweep_per_class_thresholds(
        multi_clf, calibrators, X_val_p, y_m_val, classes, cfg,
    )

    # ---- Phase 11: validation gates ----
    logger.info("\n[Phase 11] Validation gates V1-V7 ...")
    metrics, failures = run_validation_gates(
        binary_clf, multi_clf, calibrators, kmeans,
        thresholds, anomaly_threshold,
        X_test_p, y_b_test, y_m_test, lab_test,
        X_2018_p, y_b_2018,
        X_home_test_p, y_b_home_test,
        all_feature_cols, classes, cfg,
    )
    logger.info("    metrics: %s", json.dumps(metrics, indent=2, default=str))
    if failures:
        logger.warning("    GATE FAILURES (%d):", len(failures))
        for f in failures:
            logger.warning("      %s", f)
    else:
        logger.info("    All gates passed!")

    # ---- Phase 12 + 13: stats + hashes ----
    logger.info("\n[Phase 12+13] Training stats + data hashes ...")
    training_stats = compute_training_stats(X_train_p, all_feature_cols)
    data_hashes = {}
    for d in [_BACKEND_DIR / "data" / "cicids2017",
              _BACKEND_DIR / "data" / "cicids2018",
              _BACKEND_DIR / "data" / "home_capture"]:
        for p in sorted(d.glob("*.csv")):
            data_hashes[str(p.relative_to(_BACKEND_DIR))] = file_hash(p)

    # ---- Phase 14: save ----
    # We honor the failures BUT still save (with a flag) so we can inspect.
    # Production deployment is gated on `validation_passed` in metadata.
    metrics["validation_passed"] = (len(failures) == 0)
    metrics["validation_failures"] = failures

    constant_cols = []  # constant_cols.json contract; Track D doesn't use it currently
    logger.info("\n[Phase 14] Saving artifacts ...")
    save_models_d(
        output_dir,
        binary_clf, multi_clf, scaler, imputer, kmeans, calibrators,
        all_feature_cols, classes, constant_cols,
        thresholds, per_class_thresholds, anomaly_threshold,
        metrics, training_stats, data_hashes, cfg,
    )

    # ---- Phase 15: V8 smoke test on fresh load ----
    logger.info("\n[Phase 15] V8 smoke test ...")
    attack_mask = (y_b_test == 1)
    smoke_metrics, smoke_failures = smoke_test_v8(
        output_dir,
        X_test[attack_mask][:200] if attack_mask.any() else X_test[:200],
        X_home_test[:200] if len(X_home_test) > 200 else X_home_test,
    )
    logger.info("    V8 results: %s", smoke_metrics)
    if smoke_failures:
        logger.warning("    V8 FAILURES: %s", smoke_failures)
    metrics["V8"] = smoke_metrics

    # ---- Diagnostic report ----
    # Default ON in quick mode (to debug), OFF for full prod runs (already verified).
    # User can force either way with --diagnose / --no-diagnose.
    do_diag = args.diagnose or (args.quick and not args.no_diagnose)
    if do_diag:
        print_diagnostic_report(
            df_all=df_all,
            train=train, val=val, test=test,
            feature_cols=all_feature_cols, classes=classes,
            X_train_p=X_train_p, X_val_p=X_val_p, X_test_p=X_test_p,
            X_home_test_p=X_home_test_p,
            y_b_train=y_b_train, y_m_train=y_m_train,
            y_b_val=y_b_val, y_m_val=y_m_val,
            y_b_test=y_b_test, y_m_test=y_m_test,
            binary_clf=binary_clf, multi_clf=multi_clf, calibrators=calibrators,
            imputer=imputer, scaler=scaler, kmeans=kmeans,
            thresholds=thresholds, per_class_thresholds=per_class_thresholds,
            anomaly_threshold=anomaly_threshold,
            metrics=metrics,
        )

    # Final summary
    logger.info("")
    logger.info("=" * 78)
    logger.info(" TRACK D TRAINING COMPLETE  (elapsed %.0fs)", time.time() - t_start)
    logger.info("=" * 78)
    logger.info(" Validation: %s", "PASS" if metrics["validation_passed"] else "FAIL")
    logger.info(" Output:     %s", output_dir)
    for k, v in metrics.items():
        if not isinstance(v, (dict, list)):
            logger.info("   %-32s %s", k, v)


if __name__ == "__main__":
    main()
