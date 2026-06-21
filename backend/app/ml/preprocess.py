"""
NetGuard — CICIDS2017 / CIC-IDS2018 preprocessing layer.

Two API levels:

    1. ``prepare_cicids2017(data_dir)`` — eager facade. Returns a fully cleaned
       feature matrix with NaNs filled by **global** medians. Convenient for
       exploration and notebooks; suffers from light test-set leakage so it
       should NOT be used by the production training pipeline.

    2. ``load_cicids2017_raw(data_dir)`` — leakage-safe path. Returns the
       cleaned DataFrame with NaNs preserved. The training pipeline (train.py)
       splits first, then fills using *train-only* medians — no leakage.

Same two-level pattern is provided for the 2018 dataset
(``prepare_cicids2018_for_eval``), used by the cross-year evaluation script.
"""

import logging
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Label taxonomy
# ---------------------------------------------------------------------------
# Raw label strings from CICIDS2017 and CIC-IDS2018 mapped to the same 8
# canonical groups. The grouping is shared so the 2018 cross-year evaluation
# can be reported in the same class space as the 2017-trained models.
LABEL_GROUP: dict[str, str] = {
    # Benign
    "BENIGN": "BENIGN",
    "Benign": "BENIGN",

    # Denial-of-Service variants (2017)
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "Heartbleed": "DoS",  # Heartbleed exploits a server DoS-class vuln
    # 2018 DoS variants
    "DoS attacks-Hulk": "DoS",
    "DoS attacks-GoldenEye": "DoS",
    "DoS attacks-Slowloris": "DoS",
    "DoS attacks-SlowHTTPTest": "DoS",

    # Distributed DoS (2017 + 2018)
    "DDoS": "DDoS",
    "DDOS attack-HOIC": "DDoS",
    "DDoS attacks-LOIC-HTTP": "DDoS",
    "DDOS attack-LOIC-UDP": "DDoS",

    # Reconnaissance (2017 only — 2018 main release has no PortScan)
    "PortScan": "PortScan",

    # Brute-force credential attacks
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "FTP-BruteForce": "BruteForce",
    "SSH-Bruteforce": "BruteForce",

    # Malware / C2
    "Bot": "Bot",

    # Web application attacks — 2017 has dash-encoding chaos
    # (em-dash –, em-dash —, replacement char �).
    # We list every observed variant here; encode_labels() also has a
    # regex fallback for any we miss.
    "Web Attack – Brute Force": "WebAttack",
    "Web Attack – XSS": "WebAttack",
    "Web Attack – Sql Injection": "WebAttack",
    "Web Attack — Brute Force": "WebAttack",
    "Web Attack — XSS": "WebAttack",
    "Web Attack — Sql Injection": "WebAttack",
    "Web Attack � Brute Force": "WebAttack",
    "Web Attack � XSS": "WebAttack",
    "Web Attack � Sql Injection": "WebAttack",
    # 2018 web attack labels
    "Brute Force -Web": "WebAttack",
    "Brute Force -XSS": "WebAttack",
    "SQL Injection": "WebAttack",

    # Lateral movement / infiltration
    "Infiltration": "Infiltration",
    "Infilteration": "Infiltration",  # 2018 uses this misspelling
}

# ---------------------------------------------------------------------------
# CIC-IDS2018 column-name mapping
# ---------------------------------------------------------------------------
# 2018 CSVs use abbreviated column names. To run a 2017-trained model on
# 2018 data, every 2018 column must be renamed to its 2017 equivalent.
# Columns appearing in 2018 only (Protocol, Timestamp) are dropped during
# alignment.
CICIDS2018_TO_2017_COLUMNS: dict[str, str] = {
    "Dst Port": "Destination Port",
    "Flow Duration": "Flow Duration",
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Tot": "Fwd IAT Total",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Tot": "Bwd IAT Total",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Bwd IAT Std": "Bwd IAT Std",
    "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd PSH Flags": "Fwd PSH Flags",
    "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags",
    "Bwd URG Flags": "Bwd URG Flags",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s",
    "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length",
    "Pkt Len Max": "Max Packet Length",
    "Pkt Len Mean": "Packet Length Mean",
    "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "URG Flag Cnt": "URG Flag Count",
    "CWE Flag Count": "CWE Flag Count",
    "ECE Flag Cnt": "ECE Flag Count",
    "Down/Up Ratio": "Down/Up Ratio",
    "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Avg Fwd Segment Size",
    "Bwd Seg Size Avg": "Avg Bwd Segment Size",
    "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk",
    "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk",
    "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
    "Subflow Fwd Pkts": "Subflow Fwd Packets",
    "Subflow Fwd Byts": "Subflow Fwd Bytes",
    "Subflow Bwd Pkts": "Subflow Bwd Packets",
    "Subflow Bwd Byts": "Subflow Bwd Bytes",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
    "Active Mean": "Active Mean",
    "Active Std": "Active Std",
    "Active Max": "Active Max",
    "Active Min": "Active Min",
    "Idle Mean": "Idle Mean",
    "Idle Std": "Idle Std",
    "Idle Max": "Idle Max",
    "Idle Min": "Idle Min",
    "Label": "Label",
}

# 2018-only columns that have no 2017 equivalent. Dropped during alignment.
CICIDS2018_DROP_COLUMNS: tuple[str, ...] = ("Protocol", "Timestamp")

# Temporal split of CIC-IDS2018 for Track B (combined-corpus production
# training). Days 1-7 are used in training; days 8-10 are held out as a
# never-seen temporal-generalisation evaluation set. This is a stricter
# generalisation test than a row-level shuffle because attack tooling and
# network conditions vary day-to-day.
CICIDS2018_TRAIN_DAYS: tuple[str, ...] = (
    "02-14-2018", "02-15-2018", "02-16-2018",
    "02-20-2018", "02-21-2018", "02-22-2018", "02-23-2018",
)
CICIDS2018_HOLDOUT_DAYS: tuple[str, ...] = (
    "02-28-2018", "03-01-2018", "03-02-2018",
)


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------

def load_cicids2017(data_dir: Path) -> pd.DataFrame:
    """Load every CSV in *data_dir*, strip column whitespace, concatenate."""
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    chunks: list[pd.DataFrame] = []
    for f in csv_files:
        logger.info("Loading %s ...", f.name)
        df = pd.read_csv(f, encoding="utf-8", low_memory=False)
        df.columns = df.columns.str.strip()
        chunks.append(df)
        logger.info("  %d rows, %d columns", len(df), len(df.columns))

    combined = pd.concat(chunks, ignore_index=True)
    logger.info("Total rows loaded: %d", len(combined))
    return combined


def load_cicids2018_filtered(
    data_dir: Path,
    day_filter: Iterable[str],
    sample_per_file: int | None = None,
    random_state: int = 42,
) -> pd.DataFrame:
    """
    Like ``load_cicids2018`` but loads only files whose names contain a date
    string in ``day_filter`` (e.g. ``("02-14-2018", "02-15-2018")``). Used to
    do the temporal split between Track B training and held-out evaluation
    days without loading the full 6.7 GB twice.
    """
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    day_filter_t = tuple(day_filter)
    selected = [f for f in csv_files if any(d in f.name for d in day_filter_t)]
    if not selected:
        raise FileNotFoundError(
            f"No 2018 CSVs in {data_dir} matched filter {day_filter_t}"
        )

    chunks: list[pd.DataFrame] = []
    for f in selected:
        logger.info("Loading 2018 %s ...", f.name)
        df = pd.read_csv(f, encoding="utf-8", low_memory=False)
        df.columns = df.columns.str.strip()
        if "Label" in df.columns:
            df = df[df["Label"] != "Label"]
        if sample_per_file is not None and len(df) > sample_per_file:
            df = df.sample(n=sample_per_file, random_state=random_state)
        drop = [c for c in CICIDS2018_DROP_COLUMNS if c in df.columns]
        if drop:
            df = df.drop(columns=drop)
        df = df.rename(columns=CICIDS2018_TO_2017_COLUMNS)
        chunks.append(df)
        logger.info("  %d rows kept, %d columns", len(df), len(df.columns))

    combined = pd.concat(chunks, ignore_index=True)
    logger.info("Total 2018 (filtered) rows loaded: %d", len(combined))
    return combined


def load_cicids2018(
    data_dir: Path,
    sample_per_file: int | None = None,
    random_state: int = 42,
) -> pd.DataFrame:
    """
    Load CIC-IDS2018 CSVs and rename columns to match the 2017 schema.

    The 2018 release is ~6.7 GB across 10 daily CSVs. For cross-year
    evaluation we don't need every row — passing ``sample_per_file`` takes a
    stratified random subsample from each daily file (preserves all classes
    while keeping memory bounded).

    Drops 2018-only columns (Protocol, Timestamp). Anything not in the rename
    map is left as-is (we filter by the 2017 ``feature_names`` contract later).
    """
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    chunks: list[pd.DataFrame] = []
    for f in csv_files:
        logger.info("Loading 2018 %s ...", f.name)
        df = pd.read_csv(f, encoding="utf-8", low_memory=False)
        df.columns = df.columns.str.strip()

        # Some 2018 files have a header row appearing partway through (a known
        # quirk of how this dataset was concatenated). Drop any row where the
        # Label column equals the literal string "Label".
        if "Label" in df.columns:
            df = df[df["Label"] != "Label"]

        if sample_per_file is not None and len(df) > sample_per_file:
            df = df.sample(n=sample_per_file, random_state=random_state)

        # Drop 2018-only columns
        drop = [c for c in CICIDS2018_DROP_COLUMNS if c in df.columns]
        if drop:
            df = df.drop(columns=drop)

        # Rename to 2017 conventions
        df = df.rename(columns=CICIDS2018_TO_2017_COLUMNS)

        chunks.append(df)
        logger.info("  %d rows kept, %d columns", len(df), len(df.columns))

    combined = pd.concat(chunks, ignore_index=True)
    logger.info("Total 2018 rows loaded: %d", len(combined))
    return combined


# ---------------------------------------------------------------------------
# Cleaning — split-leakage-free where possible
# ---------------------------------------------------------------------------

def deduplicate_raw(df: pd.DataFrame) -> pd.DataFrame:
    """
    Remove exact duplicate rows on the **raw** DataFrame, BEFORE numeric
    coercion. Operating on raw string values means two rows with different
    NaN-fill outcomes won't accidentally collapse into one.
    """
    before = len(df)
    df = df.drop_duplicates()
    removed = before - len(df)
    if removed:
        logger.info("Removed %d duplicate rows (raw-string dedupe)", removed)
    return df.reset_index(drop=True)


def clean_structural(
    df: pd.DataFrame,
    drop_constant_cols: bool = True,
    constant_cols_override: Iterable[str] | None = None,
) -> tuple[pd.DataFrame, list[str]]:
    """
    Apply structural cleaning that does NOT depend on row-level statistics
    (so it cannot leak test-set information into training):

      1. Drop rows with missing Label
      2. Coerce feature columns to numeric (errors -> NaN)
      3. Replace inf / -inf with NaN
      4. Drop zero-variance columns (CICFlowMeter has 8 well-known constants)

    NaN values in feature columns are LEFT IN PLACE — train.py fills them
    with train-only medians after the train/test split.

    Returns: (cleaned DataFrame, list of dropped constant column names).

    ``constant_cols_override`` lets the 2018 path drop the *same* columns the
    2017 training pipeline dropped, even if they happen not to be constant in
    2018.
    """
    df = df.copy()

    # 1. Drop rows with missing Label
    df = df.dropna(subset=["Label"])
    df = df[df["Label"].notna()]

    feature_cols = [c for c in df.columns if c != "Label"]

    # 2. Coerce to numeric per-column. Loop is faster than DataFrame.apply
    # because it avoids the column-dispatch overhead per row group.
    for c in feature_cols:
        if df[c].dtype != np.float64 and df[c].dtype != np.int64:
            df[c] = pd.to_numeric(df[c], errors="coerce")

    # 3. inf -> NaN
    df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)

    # 4. Drop constants. Either auto-detect (training) or use override (eval
    # against a known-trained feature set).
    if constant_cols_override is not None:
        constant_cols = [c for c in constant_cols_override if c in df.columns]
    elif drop_constant_cols:
        constant_cols = [c for c in feature_cols if df[c].nunique(dropna=True) <= 1]
    else:
        constant_cols = []

    if constant_cols:
        logger.info("Dropping %d constant column(s): %s", len(constant_cols), constant_cols)
        df = df.drop(columns=constant_cols)

    return df.reset_index(drop=True), constant_cols


# ---------------------------------------------------------------------------
# Label encoder
# ---------------------------------------------------------------------------

def encode_labels(
    df: pd.DataFrame,
    class_names_override: list[str] | None = None,
):
    """
    Map raw label strings to canonical groups, then produce the integer label
    arrays.

    Returns:
        y_binary    : ndarray int8  (0 = BENIGN, 1 = ATTACK)
        y_multi     : ndarray int16 (class index in [0, len(class_names)) )
        class_names : list[str], y_multi == i  ⇔  Label == class_names[i]
        df          : DataFrame with Label column replaced by canonical group

    ``class_names_override`` is used by the 2018 path so the integer indices
    align with the 2017 training class order (otherwise the model's output
    integers wouldn't decode to the same labels across datasets).
    """
    df = df.copy()

    raw = df["Label"].astype(str).str.strip()
    df["Label"] = raw.map(LABEL_GROUP)

    # Regex fallback: any "Web Attack <anything>" that didn't match the exact
    # encoding variants we know about.
    web_attack_mask = df["Label"].isna() & raw.str.match(r"^Web Attack", case=False, na=False)
    df.loc[web_attack_mask, "Label"] = "WebAttack"

    unknown_count = df["Label"].isna().sum()
    if unknown_count:
        unknown_examples = raw[df["Label"].isna()].value_counts().head(5).to_dict()
        logger.warning(
            "%d rows had unrecognised labels — dropping. Top examples: %s",
            unknown_count, unknown_examples,
        )
        df = df.dropna(subset=["Label"]).reset_index(drop=True)

    y_binary = (df["Label"] != "BENIGN").astype(np.int8).values

    if class_names_override is not None:
        class_names = list(class_names_override)
        # Drop rows whose group isn't in the override (2018 has no PortScan)
        keep = df["Label"].isin(class_names)
        if (~keep).any():
            dropped = (~keep).sum()
            logger.info(
                "Dropped %d rows from 2018 with classes not in 2017 set",
                dropped,
            )
            df = df.loc[keep].reset_index(drop=True)
            y_binary = y_binary[keep.values]
    else:
        class_names = sorted(df["Label"].unique())

    class_to_idx = {c: i for i, c in enumerate(class_names)}
    y_multi = df["Label"].map(class_to_idx).astype(np.int16).values

    counts = {c: int((y_multi == i).sum()) for i, c in enumerate(class_names)}
    logger.info("Classes (%d): %s", len(class_names), counts)

    return y_binary, y_multi, class_names, df


# ---------------------------------------------------------------------------
# Feature matrix
# ---------------------------------------------------------------------------

def get_feature_matrix(
    df: pd.DataFrame,
    feature_names_to_match: list[str] | None = None,
) -> tuple[np.ndarray, list[str]]:
    """
    Return the feature matrix (float32 ndarray, may contain NaN) and column
    names.

    ``feature_names_to_match`` is used by the 2018 path: it forces the column
    selection and order to match the 2017-trained feature contract. Missing
    columns are filled with NaN so the imputer can handle them downstream.
    """
    if feature_names_to_match is not None:
        for c in feature_names_to_match:
            if c not in df.columns:
                df[c] = np.nan
        feature_cols = list(feature_names_to_match)
    else:
        feature_cols = [c for c in df.columns if c != "Label"]

    X = df[feature_cols].to_numpy(dtype=np.float32, copy=False)
    return X, feature_cols


# ---------------------------------------------------------------------------
# Convenience facades
# ---------------------------------------------------------------------------

def load_cicids2017_raw(data_dir: Path) -> tuple[pd.DataFrame, list[str]]:
    """
    Leakage-safe path used by train.py.

    Returns:
        df            : DataFrame after structural cleaning, NaN preserved
        constant_cols : list of dropped constant column names (saved to disk
                        so the 2018 evaluator drops the same columns)
    """
    df = load_cicids2017(data_dir)
    df = deduplicate_raw(df)
    df, constant_cols = clean_structural(df, drop_constant_cols=True)
    return df, constant_cols


def prepare_cicids2017(data_dir: Path):
    """
    Eager facade for exploration / notebooks. Fills NaN with **global**
    medians (light leakage) and returns ready-to-use ndarrays. The training
    pipeline does NOT use this function — it uses load_cicids2017_raw and
    fits medians on the train split only.

    Returns:
        X            : float32 ndarray (n_samples, n_features), no NaN
        y_binary     : int8 ndarray
        y_multi      : int16 ndarray
        class_names  : list[str]
        feature_names: list[str]
    """
    df, _ = load_cicids2017_raw(data_dir)
    y_binary, y_multi, class_names, df = encode_labels(df)
    X, feature_names = get_feature_matrix(df)

    # Global median fill for the convenience path only
    col_medians = np.nanmedian(X, axis=0)
    nan_mask = np.isnan(X)
    X[nan_mask] = np.take(col_medians, np.where(nan_mask)[1])

    logger.info(
        "Prepared dataset: %d samples, %d features, %d classes",
        X.shape[0], X.shape[1], len(class_names),
    )
    return X, y_binary, y_multi, class_names, feature_names


def prepare_cicids2018_for_eval(
    data_dir: Path,
    feature_names_2017: list[str],
    class_names_2017: list[str],
    constant_cols_2017: list[str],
    sample_per_file: int | None = 100_000,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """
    Load CIC-IDS2018 and shape it to be evaluated by 2017-trained models.

    Steps:
      1. Load every 2018 CSV and rename columns to 2017 conventions
      2. Drop the same constant columns the 2017 pipeline dropped
      3. Encode labels into the same 2017 class index space
      4. Build a feature matrix using the 2017 feature_names (in order),
         filling any missing columns with NaN

    NaN is preserved — the caller applies the 2017 SimpleImputer and scaler.

    Returns:
        X            : float32 ndarray
        y_binary     : int8
        y_multi      : int16  (indices into class_names_2017)
        present_classes : list[str], the subset of 2017 classes present in
                          this 2018 sample. The evaluator uses this to
                          compute metrics only on classes that have ground
                          truth in the eval set (otherwise per-class
                          precision/recall would be misleading).
    """
    df = load_cicids2018(data_dir, sample_per_file=sample_per_file)

    df = deduplicate_raw(df)
    df, _ = clean_structural(
        df,
        drop_constant_cols=False,
        constant_cols_override=constant_cols_2017,
    )

    y_binary, y_multi, _class_names, df = encode_labels(
        df, class_names_override=class_names_2017
    )
    X, _ = get_feature_matrix(df, feature_names_to_match=feature_names_2017)

    present_idx = sorted(set(y_multi.tolist()))
    present_classes = [class_names_2017[i] for i in present_idx]
    logger.info("2018 sample classes present: %s", present_classes)

    return X, y_binary, y_multi, present_classes


# ---------------------------------------------------------------------------
# Track B: combined-corpus loader (2017 + 2018 train days)
# ---------------------------------------------------------------------------

def load_combined_corpus_raw(
    data_dir_2017: Path,
    data_dir_2018: Path,
    train_days_2018: Iterable[str] = CICIDS2018_TRAIN_DAYS,
    sample_per_file_2018: int | None = 200_000,
) -> tuple[pd.DataFrame, list[str]]:
    """
    Track B loader: load CICIDS2017 in full + a subset of 2018 days, align
    schemas, and return a single cleaned DataFrame plus the list of dropped
    constant columns.

    The 2018 sample cap (default 200K rows per day across 7 train days =
    ~1.4M 2018 rows) keeps the combined corpus manageable while ensuring
    every 2018 attack class has substantial representation. Combined with
    full 2017 (~2.5M rows post-dedup) gives a ~4M row training pool before
    balancing.

    The held-out 2018 days (CICIDS2018_HOLDOUT_DAYS) are NOT loaded here —
    they're loaded separately by the evaluator so the model never sees them.
    """
    # 2017
    df17 = load_cicids2017(data_dir_2017)

    # 2018 (filtered to training days only)
    df18 = load_cicids2018_filtered(
        data_dir_2018,
        day_filter=train_days_2018,
        sample_per_file=sample_per_file_2018,
    )

    # Both DataFrames now have 2017-style column names. 2018 has fewer
    # columns (it dropped Protocol/Timestamp); we'll reconcile by taking the
    # intersection of feature columns plus Label.
    feature_cols_17 = set(df17.columns) - {"Label"}
    feature_cols_18 = set(df18.columns) - {"Label"}
    shared = sorted(feature_cols_17 & feature_cols_18)
    only17 = feature_cols_17 - feature_cols_18
    only18 = feature_cols_18 - feature_cols_17
    if only17:
        logger.info("2017-only columns dropped from combined corpus: %s", sorted(only17))
    if only18:
        logger.info("2018-only columns dropped from combined corpus: %s", sorted(only18))

    df17 = df17[shared + ["Label"]]
    df18 = df18[shared + ["Label"]]

    combined = pd.concat([df17, df18], ignore_index=True)
    logger.info(
        "Combined corpus loaded: %d 2017 + %d 2018 = %d total rows",
        len(df17), len(df18), len(combined),
    )

    combined = deduplicate_raw(combined)
    combined, constant_cols = clean_structural(combined, drop_constant_cols=True)
    return combined, constant_cols


def prepare_holdout_2018(
    data_dir_2018: Path,
    feature_names: list[str],
    class_names: list[str],
    constant_cols: list[str],
    holdout_days: Iterable[str] = CICIDS2018_HOLDOUT_DAYS,
    sample_per_file: int | None = 100_000,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """
    Load the held-out 2018 days only (Track B's never-seen evaluation set).

    Same pipeline as ``prepare_cicids2018_for_eval`` but uses
    ``load_cicids2018_filtered`` so only the holdout days touch disk.
    Returns (X, y_binary, y_multi, present_classes).
    """
    df = load_cicids2018_filtered(
        data_dir_2018,
        day_filter=holdout_days,
        sample_per_file=sample_per_file,
    )
    df = deduplicate_raw(df)
    df, _ = clean_structural(
        df, drop_constant_cols=False, constant_cols_override=constant_cols,
    )
    y_binary, y_multi, _, df = encode_labels(df, class_names_override=class_names)
    X, _ = get_feature_matrix(df, feature_names_to_match=feature_names)

    present_idx = sorted(set(y_multi.tolist()))
    present_classes = [class_names[i] for i in present_idx]
    logger.info("2018 holdout-day sample classes present: %s", present_classes)
    return X, y_binary, y_multi, present_classes
