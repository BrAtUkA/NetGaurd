"""
NetGuard - feature-importance check vs NFStream coverage.

Loads Track C's XGBoost models, pairs gain-based feature importances with
the FlowAdapter coverage status, and reports:
    1. Top-20 features overall (with coverage tag per row)
    2. Where the 14 'unavailable' features rank
    3. Total cumulative importance attributed to the unavailables
       (the fraction of model decision-power we lose to zero-fill)

Output:
    backend/app/ml/models_c/feature_importance.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# UTF-8 stdout
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import joblib
import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_BACKEND_DIR))
from app.capture.flow_adapter import FEATURE_MAP, Coverage  # noqa: E402

MODELS_C_DIR = _BACKEND_DIR / "app" / "ml" / "models_c"


def coverage_for(name: str) -> str:
    spec = FEATURE_MAP.get(name)
    if spec is None:
        return "missing_from_map"
    return spec[1].coverage


def report_for_model(model_path: Path, feature_names: list[str], label: str) -> dict:
    if not model_path.exists():
        print(f"[skip] {label}: {model_path} not found")
        return {}

    print()
    print("=" * 80)
    print(f" FEATURE IMPORTANCE — {label}".center(80))
    print(f" Model: {model_path.name}".center(80))
    print("=" * 80)

    model = joblib.load(model_path)
    importances = np.asarray(model.feature_importances_, dtype=np.float64)
    if len(importances) != len(feature_names):
        print(f"  [warn] importances length {len(importances)} != "
              f"feature_names length {len(feature_names)}")

    # Pair, sort
    rows = sorted(
        ({"name": n, "imp": float(i), "coverage": coverage_for(n)}
         for n, i in zip(feature_names, importances)),
        key=lambda r: r["imp"], reverse=True,
    )

    # Top-20 overall
    print()
    print(f" {'Rank':>4}  {'Importance':>12}  {'Cov':<14}  {'Feature'}")
    print(" " + "-" * 78)
    for i, r in enumerate(rows[:20], 1):
        cov = r["coverage"]
        marker = "!! ZERO-FILLED !!" if cov == Coverage.UNAVAILABLE else ""
        print(f" {i:>4}  {r['imp']:>12.6f}  {cov:<14}  {r['name']}  {marker}")

    # Group by coverage
    print()
    sums: dict[str, float] = {}
    counts: dict[str, int] = {}
    for r in rows:
        sums[r["coverage"]] = sums.get(r["coverage"], 0.0) + r["imp"]
        counts[r["coverage"]] = counts.get(r["coverage"], 0) + 1

    total = sum(sums.values()) or 1.0
    print(f" {'Coverage':<14}  {'#feats':>6}  {'Sum imp':>10}  {'% of model':>12}")
    print(" " + "-" * 50)
    order = [Coverage.DIRECT, Coverage.COMPUTED, Coverage.APPROXIMATED,
             Coverage.PLUGIN, Coverage.UNAVAILABLE, "missing_from_map"]
    for cov in order:
        if cov in sums:
            pct = 100.0 * sums[cov] / total
            print(f" {cov:<14}  {counts[cov]:>6d}  {sums[cov]:>10.6f}  {pct:>11.2f}%")

    # Plugin and unavailable features by rank
    plugin_rows = [r for r in rows if r["coverage"] == Coverage.PLUGIN]
    unavailable_rows = [r for r in rows if r["coverage"] == Coverage.UNAVAILABLE]

    if plugin_rows:
        print()
        print(" --- Features supplied by NetGuard plugins (load udps for these) ---")
        print(f" {'Rank':>4}  {'Importance':>12}  {'Feature'}")
        for r in plugin_rows:
            rank = next(i for i, rr in enumerate(rows, 1) if rr["name"] == r["name"])
            print(f" {rank:>4}  {r['imp']:>12.6f}  {r['name']}")

    print()
    print(" --- Still UNAVAILABLE features (no plugin yet; zero-filled) ---")
    if not unavailable_rows:
        print("   (none)")
    else:
        print(f" {'Rank':>4}  {'Importance':>12}  {'Feature'}")
        for r in unavailable_rows:
            rank = next(i for i, rr in enumerate(rows, 1) if rr["name"] == r["name"])
            print(f" {rank:>4}  {r['imp']:>12.6f}  {r['name']}")

    # Verdicts: with-plugins vs without
    plugin_pct = 100.0 * sums.get(Coverage.PLUGIN, 0.0) / total
    unavail_pct = 100.0 * sums.get(Coverage.UNAVAILABLE, 0.0) / total
    no_plugin_lost = unavail_pct + plugin_pct  # if plugins NOT loaded
    print()
    print(f" >>> Importance lost WITHOUT plugins: {no_plugin_lost:.2f}% "
          f"(plugin features {plugin_pct:.2f}% + permanent gaps {unavail_pct:.2f}%) <<<")
    print(f" >>> Importance lost WITH NetGuard plugins loaded: {unavail_pct:.2f}% <<<")
    if unavail_pct < 5:
        print("     <<< WITH PLUGINS: LOW IMPACT >>>  Live should perform near full Track C.")
    elif unavail_pct < 15:
        print("     <<< WITH PLUGINS: MEDIUM IMPACT >>>  Modest degradation; "
              "active/idle plugins would close the gap.")
    else:
        print("     <<< WITH PLUGINS: HIGH IMPACT >>>  Active/idle plugins essential.")

    return {
        "model": model_path.name,
        "label": label,
        "by_coverage_sum": sums,
        "by_coverage_count": counts,
        "unavailable_total_importance": float(sums.get(Coverage.UNAVAILABLE, 0.0)),
        "unavailable_pct_of_model": round(unavail_pct, 4),
        "top_20_overall": rows[:20],
        "unavailable_features_ranked": [
            {"name": r["name"], "importance": r["imp"],
             "rank": next(i for i, rr in enumerate(rows, 1) if rr["name"] == r["name"])}
            for r in unavailable_rows
        ],
    }


def main():
    feature_names = json.loads((MODELS_C_DIR / "feature_names.json").read_text())
    print(f"\nFeature contract: {len(feature_names)} features\n")

    out = {
        "feature_count": len(feature_names),
        "models": {
            "multiclass": report_for_model(MODELS_C_DIR / "xgboost.joblib", feature_names, "Multi-class XGBoost"),
            "binary":     report_for_model(MODELS_C_DIR / "xgboost_binary.joblib", feature_names, "Binary XGBoost"),
        },
    }
    out_path = MODELS_C_DIR / "feature_importance.json"
    out_path.write_text(json.dumps(out, indent=2))
    print()
    print(f"Saved → {out_path}")


if __name__ == "__main__":
    main()
