"""
NetGuard - FlowAdapter: NFStream NFlow -> CICFlowMeter feature vector.

Bridges live-capture flows (NFStream) to the trained model's feature space
(CICFlowMeter columns). NFStream and CICFlowMeter compute *similar* per-flow
statistics with **different names and different units** - this module
translates one to the other deterministically.

Design notes:
    * Pure mapping logic; doesn't import NFStream directly so it can be unit-
      tested with a mock and also so import doesn't fail when Npcap isn't
      installed (NFStream's C engine fails to load without it on Windows).
    * Inputs are duck-typed: anything with the required NFlow attributes works.
    * Output is a feature dict keyed by the trained model's CICIDS2017 column
      names (loaded from `feature_names.json`). The caller aligns it to a
      numpy vector via `to_feature_vector(...)`.

Coverage summary against Track C's 69 features:
    Direct map        : 36 features  (read attribute, maybe unit-convert)
    Computed map      : 13 features  (rates, ratios, derived stats)
    Approximated map  :  4 features  (Subflow* treated as bidirectional totals)
    Unavailable (zero) : 16 features  (header lengths, init window, active/idle,
                                      act_data_pkt, min_seg_size — need NFStream
                                      plugin development to populate)
    --------------------------------
    Coverage total    : 53/69 = 77%

The 16 unavailable features get zero-filled. Tree-based models (XGBoost, RF)
handle a constant-zero column gracefully — the splitter just ignores it.
For higher fidelity later we can write NFStream plugins (NFPlugin subclasses)
that compute the missing features from packet payloads.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import numpy as np

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Coverage status enum (informational, used by coverage_check.py)
# ---------------------------------------------------------------------------

class Coverage:
    DIRECT = "direct"            # NFStream attribute is read directly (maybe unit-converted)
    COMPUTED = "computed"        # derived from one or more NFStream attributes
    APPROXIMATED = "approximated"  # NFStream doesn't have an exact equivalent; close substitute used
    PLUGIN = "plugin"            # extracted by NetGuard's custom NFStream plugin (see nfstream_plugins.py).
                                 # Zero-fills gracefully if the plugin wasn't loaded.
    UNAVAILABLE = "unavailable"  # zero-filled; needs additional plugin work (active/idle stats etc.)


@dataclass
class FeatureSpec:
    """How a single CICIDS2017 feature is produced from an NFStream flow."""
    cic_name: str
    coverage: str
    nfstream_source: str        # human-readable description of source
    notes: str = ""

# ---------------------------------------------------------------------------
# The mapping itself
# ---------------------------------------------------------------------------
#
# Each entry: cic_feature_name -> (callable_or_None, FeatureSpec)
#
# - callable takes an NFlow (or duck-typed object) and returns float
# - if callable is None, the feature is zero-filled at extraction time

# Helper safe-divide
def _safe_div(a, b, default=0.0):
    return float(a) / float(b) if b else float(default)


def _udps_get(flow, attr: str, default: float = 0.0) -> float:
    """
    Safe getattr from `flow.udps.<attr>`. Returns `default` if the udps
    container is missing or the attribute hasn't been set — which happens
    when the corresponding NetGuard plugin isn't loaded into NFStreamer.
    """
    try:
        return float(getattr(flow.udps, attr))
    except (AttributeError, TypeError, ValueError):
        return float(default)


# ---------------------------------------------------------------------------
# Direct + computed extractors
# ---------------------------------------------------------------------------

def _flow_duration_us(f):  # CICFlowMeter is in microseconds; NFStream is ms
    return float(f.bidirectional_duration_ms) * 1000.0

def _src2dst_duration_us(f):
    return float(f.src2dst_duration_ms) * 1000.0

def _dst2src_duration_us(f):
    return float(f.dst2src_duration_ms) * 1000.0

def _flow_bytes_per_sec(f):
    return _safe_div(f.bidirectional_bytes, f.bidirectional_duration_ms / 1000.0)

def _flow_packets_per_sec(f):
    return _safe_div(f.bidirectional_packets, f.bidirectional_duration_ms / 1000.0)

def _fwd_packets_per_sec(f):
    return _safe_div(f.src2dst_packets, f.bidirectional_duration_ms / 1000.0)

def _bwd_packets_per_sec(f):
    return _safe_div(f.dst2src_packets, f.bidirectional_duration_ms / 1000.0)

def _down_up_ratio(f):
    # CICFlowMeter convention: dst2src / src2dst (download / upload)
    return _safe_div(f.dst2src_packets, f.src2dst_packets)

def _avg_packet_size(f):
    return _safe_div(f.bidirectional_bytes, f.bidirectional_packets)

def _avg_fwd_segment_size(f):
    return _safe_div(f.src2dst_bytes, f.src2dst_packets)

def _avg_bwd_segment_size(f):
    return _safe_div(f.dst2src_bytes, f.dst2src_packets)

def _packet_length_variance(f):
    return float(f.bidirectional_stddev_ps) ** 2


# Mapping: CIC feature name -> (extractor_or_None, spec)
FEATURE_MAP: dict[str, tuple] = {
    # --- Direct attribute reads ---
    "Destination Port": (lambda f: float(f.dst_port),
        FeatureSpec("Destination Port", Coverage.DIRECT, "dst_port")),
    "Flow Duration": (_flow_duration_us,
        FeatureSpec("Flow Duration", Coverage.DIRECT,
                    "bidirectional_duration_ms x 1000",
                    "unit conversion ms -> us to match CICFlowMeter")),
    "Total Fwd Packets": (lambda f: float(f.src2dst_packets),
        FeatureSpec("Total Fwd Packets", Coverage.DIRECT, "src2dst_packets")),
    "Total Backward Packets": (lambda f: float(f.dst2src_packets),
        FeatureSpec("Total Backward Packets", Coverage.DIRECT, "dst2src_packets")),
    "Total Length of Fwd Packets": (lambda f: float(f.src2dst_bytes),
        FeatureSpec("Total Length of Fwd Packets", Coverage.DIRECT, "src2dst_bytes")),
    "Total Length of Bwd Packets": (lambda f: float(f.dst2src_bytes),
        FeatureSpec("Total Length of Bwd Packets", Coverage.DIRECT, "dst2src_bytes")),

    "Fwd Packet Length Max":  (lambda f: float(f.src2dst_max_ps),    FeatureSpec("Fwd Packet Length Max",  Coverage.DIRECT, "src2dst_max_ps")),
    "Fwd Packet Length Min":  (lambda f: float(f.src2dst_min_ps),    FeatureSpec("Fwd Packet Length Min",  Coverage.DIRECT, "src2dst_min_ps")),
    "Fwd Packet Length Mean": (lambda f: float(f.src2dst_mean_ps),   FeatureSpec("Fwd Packet Length Mean", Coverage.DIRECT, "src2dst_mean_ps")),
    "Fwd Packet Length Std":  (lambda f: float(f.src2dst_stddev_ps), FeatureSpec("Fwd Packet Length Std",  Coverage.DIRECT, "src2dst_stddev_ps")),
    "Bwd Packet Length Max":  (lambda f: float(f.dst2src_max_ps),    FeatureSpec("Bwd Packet Length Max",  Coverage.DIRECT, "dst2src_max_ps")),
    "Bwd Packet Length Min":  (lambda f: float(f.dst2src_min_ps),    FeatureSpec("Bwd Packet Length Min",  Coverage.DIRECT, "dst2src_min_ps")),
    "Bwd Packet Length Mean": (lambda f: float(f.dst2src_mean_ps),   FeatureSpec("Bwd Packet Length Mean", Coverage.DIRECT, "dst2src_mean_ps")),
    "Bwd Packet Length Std":  (lambda f: float(f.dst2src_stddev_ps), FeatureSpec("Bwd Packet Length Std",  Coverage.DIRECT, "dst2src_stddev_ps")),

    # --- Computed: rates ---
    "Flow Bytes/s":   (_flow_bytes_per_sec,   FeatureSpec("Flow Bytes/s",   Coverage.COMPUTED, "bidirectional_bytes / (duration_ms/1000)")),
    "Flow Packets/s": (_flow_packets_per_sec, FeatureSpec("Flow Packets/s", Coverage.COMPUTED, "bidirectional_packets / (duration_ms/1000)")),

    # --- Direct: IATs (with unit conversion to microseconds) ---
    "Flow IAT Mean":  (lambda f: float(f.bidirectional_mean_piat_ms)   * 1000.0, FeatureSpec("Flow IAT Mean",  Coverage.DIRECT, "bidirectional_mean_piat_ms x 1000",  "ms -> us")),
    "Flow IAT Std":   (lambda f: float(f.bidirectional_stddev_piat_ms) * 1000.0, FeatureSpec("Flow IAT Std",   Coverage.DIRECT, "bidirectional_stddev_piat_ms x 1000", "ms -> us")),
    "Flow IAT Max":   (lambda f: float(f.bidirectional_max_piat_ms)    * 1000.0, FeatureSpec("Flow IAT Max",   Coverage.DIRECT, "bidirectional_max_piat_ms x 1000",   "ms -> us")),
    "Flow IAT Min":   (lambda f: float(f.bidirectional_min_piat_ms)    * 1000.0, FeatureSpec("Flow IAT Min",   Coverage.DIRECT, "bidirectional_min_piat_ms x 1000",   "ms -> us")),

    "Fwd IAT Total":  (_src2dst_duration_us, FeatureSpec("Fwd IAT Total", Coverage.COMPUTED, "src2dst_duration_ms x 1000",  "duration is sum of fwd IATs")),
    "Fwd IAT Mean":   (lambda f: float(f.src2dst_mean_piat_ms)   * 1000.0, FeatureSpec("Fwd IAT Mean",  Coverage.DIRECT, "src2dst_mean_piat_ms x 1000",   "ms -> us")),
    "Fwd IAT Std":    (lambda f: float(f.src2dst_stddev_piat_ms) * 1000.0, FeatureSpec("Fwd IAT Std",   Coverage.DIRECT, "src2dst_stddev_piat_ms x 1000", "ms -> us")),
    "Fwd IAT Max":    (lambda f: float(f.src2dst_max_piat_ms)    * 1000.0, FeatureSpec("Fwd IAT Max",   Coverage.DIRECT, "src2dst_max_piat_ms x 1000",    "ms -> us")),
    "Fwd IAT Min":    (lambda f: float(f.src2dst_min_piat_ms)    * 1000.0, FeatureSpec("Fwd IAT Min",   Coverage.DIRECT, "src2dst_min_piat_ms x 1000",    "ms -> us")),

    "Bwd IAT Total":  (_dst2src_duration_us, FeatureSpec("Bwd IAT Total", Coverage.COMPUTED, "dst2src_duration_ms x 1000",  "duration is sum of bwd IATs")),
    "Bwd IAT Mean":   (lambda f: float(f.dst2src_mean_piat_ms)   * 1000.0, FeatureSpec("Bwd IAT Mean",  Coverage.DIRECT, "dst2src_mean_piat_ms x 1000",   "ms -> us")),
    "Bwd IAT Std":    (lambda f: float(f.dst2src_stddev_piat_ms) * 1000.0, FeatureSpec("Bwd IAT Std",   Coverage.DIRECT, "dst2src_stddev_piat_ms x 1000", "ms -> us")),
    "Bwd IAT Max":    (lambda f: float(f.dst2src_max_piat_ms)    * 1000.0, FeatureSpec("Bwd IAT Max",   Coverage.DIRECT, "dst2src_max_piat_ms x 1000",    "ms -> us")),
    "Bwd IAT Min":    (lambda f: float(f.dst2src_min_piat_ms)    * 1000.0, FeatureSpec("Bwd IAT Min",   Coverage.DIRECT, "dst2src_min_piat_ms x 1000",    "ms -> us")),

    # --- Direction-specific TCP flags ---
    "Fwd PSH Flags":  (lambda f: float(f.src2dst_psh_packets), FeatureSpec("Fwd PSH Flags",  Coverage.DIRECT, "src2dst_psh_packets")),
    "Fwd URG Flags":  (lambda f: float(f.src2dst_urg_packets), FeatureSpec("Fwd URG Flags",  Coverage.DIRECT, "src2dst_urg_packets")),

    # --- Computed: rates per direction ---
    "Fwd Packets/s":  (_fwd_packets_per_sec, FeatureSpec("Fwd Packets/s", Coverage.COMPUTED, "src2dst_packets / (bidirectional_duration_ms/1000)")),
    "Bwd Packets/s":  (_bwd_packets_per_sec, FeatureSpec("Bwd Packets/s", Coverage.COMPUTED, "dst2src_packets / (bidirectional_duration_ms/1000)")),

    # --- Direct: bidirectional packet-size aggregates ---
    "Min Packet Length":    (lambda f: float(f.bidirectional_min_ps),    FeatureSpec("Min Packet Length",    Coverage.DIRECT, "bidirectional_min_ps")),
    "Max Packet Length":    (lambda f: float(f.bidirectional_max_ps),    FeatureSpec("Max Packet Length",    Coverage.DIRECT, "bidirectional_max_ps")),
    "Packet Length Mean":   (lambda f: float(f.bidirectional_mean_ps),   FeatureSpec("Packet Length Mean",   Coverage.DIRECT, "bidirectional_mean_ps")),
    "Packet Length Std":    (lambda f: float(f.bidirectional_stddev_ps), FeatureSpec("Packet Length Std",    Coverage.DIRECT, "bidirectional_stddev_ps")),
    "Packet Length Variance": (_packet_length_variance,                  FeatureSpec("Packet Length Variance", Coverage.COMPUTED, "bidirectional_stddev_ps^2", "variance = std^2")),

    # --- Bidirectional flag counts ---
    "FIN Flag Count": (lambda f: float(f.bidirectional_fin_packets), FeatureSpec("FIN Flag Count", Coverage.DIRECT, "bidirectional_fin_packets")),
    "SYN Flag Count": (lambda f: float(f.bidirectional_syn_packets), FeatureSpec("SYN Flag Count", Coverage.DIRECT, "bidirectional_syn_packets")),
    "RST Flag Count": (lambda f: float(f.bidirectional_rst_packets), FeatureSpec("RST Flag Count", Coverage.DIRECT, "bidirectional_rst_packets")),
    "PSH Flag Count": (lambda f: float(f.bidirectional_psh_packets), FeatureSpec("PSH Flag Count", Coverage.DIRECT, "bidirectional_psh_packets")),
    "ACK Flag Count": (lambda f: float(f.bidirectional_ack_packets), FeatureSpec("ACK Flag Count", Coverage.DIRECT, "bidirectional_ack_packets")),
    "URG Flag Count": (lambda f: float(f.bidirectional_urg_packets), FeatureSpec("URG Flag Count", Coverage.DIRECT, "bidirectional_urg_packets")),
    "CWE Flag Count": (lambda f: float(f.bidirectional_cwr_packets), FeatureSpec("CWE Flag Count", Coverage.DIRECT, "bidirectional_cwr_packets",
                                                                                "CIC's 'CWE' is RFC 3168 'CWR' (NFStream's name)")),
    "ECE Flag Count": (lambda f: float(f.bidirectional_ece_packets), FeatureSpec("ECE Flag Count", Coverage.DIRECT, "bidirectional_ece_packets")),

    # --- Computed: ratios + segment averages ---
    "Down/Up Ratio":         (_down_up_ratio,         FeatureSpec("Down/Up Ratio",         Coverage.COMPUTED, "dst2src_packets / src2dst_packets")),
    "Average Packet Size":   (_avg_packet_size,       FeatureSpec("Average Packet Size",   Coverage.COMPUTED, "bidirectional_bytes / bidirectional_packets")),
    "Avg Fwd Segment Size":  (_avg_fwd_segment_size,  FeatureSpec("Avg Fwd Segment Size",  Coverage.COMPUTED, "src2dst_bytes / src2dst_packets")),
    "Avg Bwd Segment Size":  (_avg_bwd_segment_size,  FeatureSpec("Avg Bwd Segment Size",  Coverage.COMPUTED, "dst2src_bytes / dst2src_packets")),

    # --- Approximated: Subflow* (NFStream has no subflow concept) ---
    "Subflow Fwd Packets":   (lambda f: float(f.src2dst_packets),  FeatureSpec("Subflow Fwd Packets", Coverage.APPROXIMATED, "src2dst_packets",  "NFStream has no subflow subdivision; using total")),
    "Subflow Fwd Bytes":     (lambda f: float(f.src2dst_bytes),    FeatureSpec("Subflow Fwd Bytes",   Coverage.APPROXIMATED, "src2dst_bytes",    "ditto")),
    "Subflow Bwd Packets":   (lambda f: float(f.dst2src_packets),  FeatureSpec("Subflow Bwd Packets", Coverage.APPROXIMATED, "dst2src_packets",  "ditto")),
    "Subflow Bwd Bytes":     (lambda f: float(f.dst2src_bytes),    FeatureSpec("Subflow Bwd Bytes",   Coverage.APPROXIMATED, "dst2src_bytes",    "ditto")),

    # --- Filled by NetGuard NFStream plugins (see nfstream_plugins.py) ---
    # Falls back to 0.0 if the plugin isn't loaded. ~17% of model importance
    # depends on these — load the plugins for live capture.
    "Fwd Header Length":       (lambda f: _udps_get(f, "fwd_header_length"),
        FeatureSpec("Fwd Header Length",       Coverage.PLUGIN, "udps.fwd_header_length",       "HeaderLengths plugin")),
    "Bwd Header Length":       (lambda f: _udps_get(f, "bwd_header_length"),
        FeatureSpec("Bwd Header Length",       Coverage.PLUGIN, "udps.bwd_header_length",       "HeaderLengths plugin")),
    "Init_Win_bytes_forward":  (lambda f: _udps_get(f, "init_win_bytes_forward"),
        FeatureSpec("Init_Win_bytes_forward",  Coverage.PLUGIN, "udps.init_win_bytes_forward",  "InitWinBytes plugin")),
    "Init_Win_bytes_backward": (lambda f: _udps_get(f, "init_win_bytes_backward"),
        FeatureSpec("Init_Win_bytes_backward", Coverage.PLUGIN, "udps.init_win_bytes_backward", "InitWinBytes plugin")),
    "act_data_pkt_fwd":        (lambda f: _udps_get(f, "act_data_pkt_fwd"),
        FeatureSpec("act_data_pkt_fwd",        Coverage.PLUGIN, "udps.act_data_pkt_fwd",        "ActDataPktFwd plugin")),
    "min_seg_size_forward":    (lambda f: _udps_get(f, "min_seg_size_forward"),
        FeatureSpec("min_seg_size_forward",    Coverage.PLUGIN, "udps.min_seg_size_forward",    "MinSegSizeForward plugin")),

    # --- Still unavailable (no plugin written; needs active/idle state machine) ---
    "Active Mean":             (None, FeatureSpec("Active Mean",             Coverage.UNAVAILABLE, "(plugin not yet written)", "active/idle period subdivision")),
    "Active Std":              (None, FeatureSpec("Active Std",              Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
    "Active Max":              (None, FeatureSpec("Active Max",              Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
    "Active Min":              (None, FeatureSpec("Active Min",              Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
    "Idle Mean":               (None, FeatureSpec("Idle Mean",               Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
    "Idle Std":                (None, FeatureSpec("Idle Std",                Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
    "Idle Max":                (None, FeatureSpec("Idle Max",                Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
    "Idle Min":                (None, FeatureSpec("Idle Min",                Coverage.UNAVAILABLE, "(plugin not yet written)", "ditto")),
}


# ---------------------------------------------------------------------------
# FlowAdapter — the public API
# ---------------------------------------------------------------------------

@dataclass
class FlowAdapter:
    """
    Convert NFStream NFlow objects into the trained model's feature space.

    Usage:
        adapter = FlowAdapter.from_models_dir(Path("backend/app/ml/models_c"))
        feature_dict = adapter.flow_to_features(nfstream_flow)
        feature_vector = adapter.to_feature_vector(feature_dict)  # ndarray (n_features,)
        # then: imputer.transform([feature_vector]); scaler.transform; predict
    """

    feature_names: list[str]
    constant_cols: list[str]
    _missing_logged: set[str] = field(default_factory=set, init=False)

    # --- factory --------------------------------------------------------------

    @classmethod
    def from_models_dir(cls, models_dir: Path) -> "FlowAdapter":
        """Load the inference contract (feature_names + constant_cols) from disk."""
        feat = json.loads((models_dir / "feature_names.json").read_text())
        const = json.loads((models_dir / "constant_cols.json").read_text())
        return cls(feature_names=feat, constant_cols=const)

    # --- core extractors ------------------------------------------------------

    def flow_to_features(self, nfstream_flow: Any) -> dict[str, float]:
        """
        Run the full mapping. Returns a dict keyed by CICIDS2017 feature name.

        Missing-from-mapping features are returned as NaN — NOT zero. The
        downstream imputer (fitted on the training set) fills NaN with the
        per-column train median, which is the value the model effectively
        "expects" for an unknown feature. Zero-filling would be wrong because
        zero is rarely a typical value for most CIC flow features (e.g. mean
        packet size, IATs).

        Any AttributeError / non-finite value on a "direct" mapping is also
        caught and NaN-filled with a one-time log warning (so a future
        NFStream version with renamed attributes degrades softly).
        """
        out: dict[str, float] = {}
        for cic_name in self.feature_names:
            spec = FEATURE_MAP.get(cic_name)
            if spec is None:
                if cic_name not in self._missing_logged:
                    logger.warning(
                        "FlowAdapter: feature %r not in FEATURE_MAP - "
                        "NaN-filling (imputer will use train median).", cic_name,
                    )
                    self._missing_logged.add(cic_name)
                out[cic_name] = float("nan")
                continue

            extractor, _meta = spec
            if extractor is None:  # plugin-required, plugin may not be loaded
                out[cic_name] = float("nan")
                continue
            try:
                v = extractor(nfstream_flow)
                if not np.isfinite(v):
                    v = float("nan")
                out[cic_name] = float(v)
            except (AttributeError, TypeError, ZeroDivisionError) as e:
                if cic_name not in self._missing_logged:
                    logger.warning(
                        "FlowAdapter: extractor for %r failed (%s) - NaN-filling.",
                        cic_name, e,
                    )
                    self._missing_logged.add(cic_name)
                out[cic_name] = float("nan")
        return out

    def to_feature_vector(
        self, feature_dict: dict[str, float], dtype: np.dtype = np.float32,
    ) -> np.ndarray:
        """
        Align a feature dict into the exact column order the trained model
        expects, returning a 1-D ndarray of shape (n_features,).

        Missing keys, NaN, and ±inf are all converted to NaN so the
        imputer (fitted on training data) can fill with the train median —
        the same value distribution the model was trained against.
        """
        vec = np.array(
            [feature_dict.get(name, float("nan")) for name in self.feature_names],
            dtype=dtype,
        )
        # CICFlowMeter produces ±inf in some columns (e.g. Bytes/s on
        # zero-duration flows). The imputer accepts NaN but not inf; convert.
        vec[~np.isfinite(vec)] = np.float32("nan")
        return vec

    def flow_to_feature_vector(
        self, nfstream_flow: Any, dtype: np.dtype = np.float32,
    ) -> np.ndarray:
        """Convenience: extract + align in one call."""
        return self.to_feature_vector(self.flow_to_features(nfstream_flow), dtype=dtype)

    # --- introspection --------------------------------------------------------

    def coverage_report(self) -> dict[str, list[str]]:
        """
        Group every feature in `feature_names` by its coverage status.
        Used by `coverage_check.py` to print a static (no-NFStream-needed)
        coverage report.
        """
        groups: dict[str, list[str]] = {
            Coverage.DIRECT: [],
            Coverage.COMPUTED: [],
            Coverage.APPROXIMATED: [],
            Coverage.PLUGIN: [],
            Coverage.UNAVAILABLE: [],
            "missing_from_map": [],
        }
        for name in self.feature_names:
            spec = FEATURE_MAP.get(name)
            if spec is None:
                groups["missing_from_map"].append(name)
            else:
                _extr, meta = spec
                groups[meta.coverage].append(name)
        return groups

    def feature_specs(self) -> list[FeatureSpec]:
        """Return the FeatureSpec for every feature the model expects."""
        specs = []
        for name in self.feature_names:
            spec = FEATURE_MAP.get(name)
            if spec is None:
                specs.append(FeatureSpec(name, "missing_from_map", "(none)", "no mapping defined"))
            else:
                specs.append(spec[1])
        return specs


# ---------------------------------------------------------------------------
# A minimal duck-typed mock for unit testing without NFStream
# ---------------------------------------------------------------------------

class _MockUDPS:
    """Bag-of-attrs to mimic NFStream's flow.udps container."""
    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


class MockNFlow:
    """
    Simple object that satisfies the NFlow interface FEATURE_MAP needs.

    Construct with sane TCP-flow defaults; override fields you want to test.
    The `udps` container mimics what the NetGuard plugins would populate at
    capture time, so the smoke test exercises the plugin code path too.

    Useful for both unit tests and the coverage_check script's smoke test.
    """

    def __init__(self, **overrides):
        defaults = dict(
            # ports / protocol
            src_port=51234, dst_port=443, protocol=6,
            # timing (ms)
            bidirectional_duration_ms=5000.0,
            src2dst_duration_ms=5000.0,
            dst2src_duration_ms=4900.0,
            # totals
            bidirectional_packets=12, bidirectional_bytes=2400,
            src2dst_packets=7, src2dst_bytes=1400,
            dst2src_packets=5, dst2src_bytes=1000,
            # packet-size stats
            bidirectional_min_ps=64, bidirectional_max_ps=400, bidirectional_mean_ps=200, bidirectional_stddev_ps=80,
            src2dst_min_ps=64, src2dst_max_ps=400, src2dst_mean_ps=200, src2dst_stddev_ps=80,
            dst2src_min_ps=64, dst2src_max_ps=400, dst2src_mean_ps=200, dst2src_stddev_ps=80,
            # IAT stats (ms)
            bidirectional_min_piat_ms=10.0, bidirectional_max_piat_ms=500.0, bidirectional_mean_piat_ms=200.0, bidirectional_stddev_piat_ms=100.0,
            src2dst_min_piat_ms=10.0, src2dst_max_piat_ms=500.0, src2dst_mean_piat_ms=250.0, src2dst_stddev_piat_ms=120.0,
            dst2src_min_piat_ms=10.0, dst2src_max_piat_ms=500.0, dst2src_mean_piat_ms=180.0, dst2src_stddev_piat_ms=90.0,
            # flag counts
            bidirectional_syn_packets=2, bidirectional_cwr_packets=0, bidirectional_ece_packets=0,
            bidirectional_urg_packets=0, bidirectional_ack_packets=10, bidirectional_psh_packets=4,
            bidirectional_rst_packets=0, bidirectional_fin_packets=2,
            src2dst_syn_packets=1, src2dst_cwr_packets=0, src2dst_ece_packets=0,
            src2dst_urg_packets=0, src2dst_ack_packets=6, src2dst_psh_packets=3,
            src2dst_rst_packets=0, src2dst_fin_packets=1,
            dst2src_syn_packets=1, dst2src_cwr_packets=0, dst2src_ece_packets=0,
            dst2src_urg_packets=0, dst2src_ack_packets=4, dst2src_psh_packets=1,
            dst2src_rst_packets=0, dst2src_fin_packets=1,
        )
        # Pull plugin-attrs out of overrides; everything else lands on self.
        udps_kwargs = dict(
            init_win_bytes_forward=64240,
            init_win_bytes_backward=29200,
            fwd_header_length=140,
            bwd_header_length=100,
            act_data_pkt_fwd=4,
            min_seg_size_forward=20,
        )
        for k in list(udps_kwargs.keys()):
            if k in overrides:
                udps_kwargs[k] = overrides.pop(k)

        defaults.update(overrides)
        for k, v in defaults.items():
            setattr(self, k, v)
        self.udps = _MockUDPS(**udps_kwargs)
