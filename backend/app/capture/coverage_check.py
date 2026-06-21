"""
NetGuard - NFStream coverage diagnostic.

Runs three checks against the FlowAdapter:
    1. Static coverage report - groups every Track C feature into one of
       {direct, computed, approximated, unavailable, missing_from_map}.
       Doesn't need NFStream to be importable - works on any machine.
    2. Mock smoke test - feeds a synthetic NFlow-shaped object through the
       adapter and verifies every feature comes out as a real number.
    3. (Optional) Live / PCAP test - if NFStream is importable AND either
       Npcap is installed (live mode) or a PCAP file path is provided
       (offline mode), runs NFStream on real packets and verifies the
       adapter against actual NFlow objects.

Run from project root:
    python backend/app/capture/coverage_check.py
    python backend/app/capture/coverage_check.py --pcap path/to/file.pcap
    python backend/app/capture/coverage_check.py --interface "Wi-Fi" --duration 30
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# UTF-8 stdout on Windows
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))
from app.capture.flow_adapter import (  # noqa: E402
    FEATURE_MAP, Coverage, FlowAdapter, MockNFlow,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

MODELS_C_DIR = _BACKEND_DIR / "app" / "ml" / "models_c"


# ---------------------------------------------------------------------------
# 1. Static coverage report
# ---------------------------------------------------------------------------

def static_coverage(adapter: FlowAdapter) -> int:
    groups = adapter.coverage_report()
    total = sum(len(v) for v in groups.values())

    print()
    print("=" * 76)
    print(" STATIC COVERAGE REPORT (Track C feature contract)".center(76))
    print("=" * 76)
    print(f" Total features expected by model: {total}")
    print()

    headline = [
        (Coverage.DIRECT,       "Direct (read attribute, maybe unit-convert)"),
        (Coverage.COMPUTED,     "Computed (derived from NFStream attributes)"),
        (Coverage.APPROXIMATED, "Approximated (close substitute, not exact)"),
        (Coverage.PLUGIN,       "NetGuard plugin (load udps for full coverage)"),
        (Coverage.UNAVAILABLE,  "Unavailable (zero-fill; further plugin work)"),
        ("missing_from_map",    "Missing from FEATURE_MAP (BUG - fix me)"),
    ]
    for key, label in headline:
        names = groups.get(key, [])
        pct = 100.0 * len(names) / max(total, 1)
        print(f" [{key:<13}] {len(names):3d}  ({pct:5.1f}%)  {label}")
    print()

    covered_no_plugins = (
        len(groups.get(Coverage.DIRECT, [])) +
        len(groups.get(Coverage.COMPUTED, [])) +
        len(groups.get(Coverage.APPROXIMATED, []))
    )
    covered_with_plugins = covered_no_plugins + len(groups.get(Coverage.PLUGIN, []))
    pct_no = 100.0 * covered_no_plugins / max(total, 1)
    pct_yes = 100.0 * covered_with_plugins / max(total, 1)
    print(f" >>> Coverage WITHOUT plugins: {covered_no_plugins}/{total} = {pct_no:.1f}%")
    print(f" >>> Coverage WITH NetGuard plugins loaded: {covered_with_plugins}/{total} = {pct_yes:.1f}%")
    print()

    # Show details per group (compact)
    for key, label in headline:
        names = groups.get(key, [])
        if not names:
            continue
        print(f" --- {label} ---")
        for name in names:
            spec = FEATURE_MAP.get(name)
            if spec is None:
                print(f"   {name:<30}  (no mapping)")
            else:
                _extr, meta = spec
                src = meta.nfstream_source
                if meta.notes:
                    src = f"{src}  // {meta.notes}"
                print(f"   {name:<30}  {src}")
        print()

    print("=" * 76)
    return 0 if not groups.get("missing_from_map", []) else 1


# ---------------------------------------------------------------------------
# 2. Mock smoke test
# ---------------------------------------------------------------------------

def mock_smoke_test(adapter: FlowAdapter) -> int:
    print()
    print("=" * 76)
    print(" MOCK SMOKE TEST (synthetic flow)".center(76))
    print("=" * 76)

    mock = MockNFlow()
    feats = adapter.flow_to_features(mock)
    vec = adapter.to_feature_vector(feats)

    n = len(vec)
    n_nonzero = int((vec != 0).sum())
    n_finite = int(np.isfinite(vec).sum())

    print(f" Vector shape         : {vec.shape}")
    print(f" Vector dtype         : {vec.dtype}")
    print(f" Non-zero values      : {n_nonzero} / {n}")
    print(f" Finite values        : {n_finite} / {n}")
    print(f" Min / Max / Mean     : {vec.min():.4f} / {vec.max():.4f} / {vec.mean():.4f}")
    print()

    # Show a sample of features with their values
    print(" --- Sample feature values ---")
    sample_keys = list(feats.keys())[:10]
    for k in sample_keys:
        print(f"   {k:<30}  {feats[k]:>14.4f}")
    print(f"   ... ({len(feats) - 10} more)")
    print()

    if n_finite != n:
        print(f" FAIL: {n - n_finite} non-finite values in feature vector")
        return 1
    if n_nonzero == 0:
        print(" FAIL: feature vector is all zeros")
        return 1

    print(" SMOKE TEST PASSED")
    print("=" * 76)
    return 0


# ---------------------------------------------------------------------------
# 3. Live / offline NFStream test
# ---------------------------------------------------------------------------

def nfstream_test(adapter: FlowAdapter, pcap: str | None, interface: str | None,
                  duration: int) -> int:
    print()
    print("=" * 76)
    print(" NFSTREAM LIVE/OFFLINE TEST".center(76))
    print("=" * 76)

    # Ensure Npcap's DLL directory is on the loader search path before
    # importing nfstream (Windows-only no-op elsewhere).
    from app.capture._npcap_setup import ensure_npcap_dll_path
    added = ensure_npcap_dll_path()
    if added:
        print(f" Added DLL search path(s): {added}")

    try:
        from nfstream import NFStreamer
        from app.capture.nfstream_plugins import get_netguard_plugins
    except ImportError as e:
        print(f" SKIP - NFStream not importable: {e}")
        if "DLL" in str(e):
            print(" Hint: install Npcap from https://npcap.com (default install OK).")
        return 0

    plugins = get_netguard_plugins()
    print(f" NetGuard plugins loaded: {[type(p).__name__ for p in plugins]}")

    if pcap:
        print(f" Source: PCAP file = {pcap}")
        kwargs = dict(source=pcap, statistical_analysis=True, udps=plugins)
    elif interface:
        # Auto-resolve friendly names like "Ethernet" -> \Device\NPF_{GUID}
        from app.capture._npcap_setup import resolve_interface
        try:
            resolved = resolve_interface(interface)
        except ValueError as e:
            print(f" FAIL - {e}")
            return 1
        if resolved != interface:
            print(f" Source: live capture on {interface!r} -> {resolved}")
        else:
            print(f" Source: live capture on {interface!r}")
        print(f" Duration cap: {duration}s")
        kwargs = dict(
            source=resolved,
            statistical_analysis=True,
            udps=plugins,
            idle_timeout=10,
            active_timeout=duration,
        )
    else:
        print(" SKIP - no --pcap or --interface provided")
        return 0

    try:
        streamer = NFStreamer(**kwargs)
    except Exception as e:
        print(f" FAIL - NFStreamer construction failed: {e}")
        return 1

    n_flows = 0
    n_ok = 0
    issues: dict[str, int] = {}
    sample_dump = None

    for flow in streamer:
        n_flows += 1
        feats = adapter.flow_to_features(flow)
        vec = adapter.to_feature_vector(feats)
        if not np.isfinite(vec).all():
            issues["non_finite_values"] = issues.get("non_finite_values", 0) + 1
        else:
            n_ok += 1
        if sample_dump is None:
            sample_dump = feats
        if interface and n_flows >= 100:
            break

    if n_flows == 0:
        print(" No flows captured. (For live: try a different interface, generate "
              "some traffic, or increase duration.)")
        return 1

    print(f" Total flows : {n_flows}")
    print(f" Adapter OK  : {n_ok}")
    print(f" Issues      : {dict(issues) if issues else 'none'}")
    print()
    if sample_dump is not None:
        print(" --- Sample real flow (first 10 features) ---")
        for k in list(sample_dump.keys())[:10]:
            print(f"   {k:<30}  {sample_dump[k]:>14.4f}")
    print()
    print("=" * 76)
    return 0 if n_ok > 0 else 1


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="NetGuard NFStream coverage diagnostic")
    parser.add_argument("--pcap", help="Path to a PCAP file (offline NFStream test)")
    parser.add_argument("--interface", help="Network interface friendly name "
                        "(e.g. 'Ethernet') OR raw NPF device path. Friendly names "
                        "are auto-resolved on Windows.")
    parser.add_argument("--duration", type=int, default=30,
                        help="Live capture seconds (default 30)")
    parser.add_argument("--list-interfaces", action="store_true",
                        help="List available Windows network interfaces and exit")
    parser.add_argument("--models-dir", default=str(MODELS_C_DIR),
                        help=f"Track C models dir (default {MODELS_C_DIR})")
    args = parser.parse_args()

    if args.list_interfaces:
        from app.capture._npcap_setup import list_windows_interfaces
        ifaces = list_windows_interfaces()
        print(f"\n{'Friendly name':<35}  NPF device path")
        print("-" * 80)
        for i in ifaces:
            print(f"  {i['name']:<33}  {i['npf_device']}")
        sys.exit(0)

    models_dir = Path(args.models_dir)
    if not (models_dir / "feature_names.json").exists():
        logger.error("feature_names.json not found in %s. Train Track C first: "
                     "`python backend/app/ml/train_production.py`", models_dir)
        sys.exit(2)

    adapter = FlowAdapter.from_models_dir(models_dir)

    rc1 = static_coverage(adapter)
    rc2 = mock_smoke_test(adapter)
    nfstream_ran = bool(args.pcap or args.interface)
    rc3 = nfstream_test(adapter, pcap=args.pcap, interface=args.interface,
                        duration=args.duration)

    print()
    print("=" * 76)
    print(" FINAL VERDICT".center(76))
    print("=" * 76)
    print(f"   static coverage report : {'OK' if rc1 == 0 else 'FAIL'}")
    print(f"   mock smoke test        : {'OK' if rc2 == 0 else 'FAIL'}")
    if nfstream_ran:
        print(f"   NFStream live/offline  : {'OK' if rc3 == 0 else 'FAIL'}")
    else:
        print(f"   NFStream live/offline  : SKIPPED (no --pcap or --interface)")
    print("=" * 76)
    sys.exit(max(rc1, rc2, rc3))


if __name__ == "__main__":
    main()
