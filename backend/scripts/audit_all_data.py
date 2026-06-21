"""Full inventory + composition audit across all data we have for Track D."""
from __future__ import annotations

import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

from collections import Counter
from pathlib import Path

import pandas as pd

_BACKEND_DIR = Path(__file__).resolve().parent.parent


def _read_label_counts(path: Path) -> Counter:
    c: Counter = Counter()
    try:
        # Find the label column
        head = pd.read_csv(path, low_memory=False, nrows=2)
        head.columns = head.columns.str.strip()
        label_cands = [col for col in head.columns if col.strip().lower() == "label"]
        if not label_cands:
            return Counter({"NO_LABEL_COL": 0})
        col = label_cands[0]
        # Find the actual unstripped name in file
        full = pd.read_csv(path, low_memory=False)
        full.columns = full.columns.str.strip()
        for v in full[col].dropna():
            c[str(v).strip().replace("\xc3\x82\xc2\x96", "-")] += 1
    except Exception as e:
        c[f"ERROR:{type(e).__name__}"] += 1
    return c


def main():
    print("=" * 78)
    print(" CIC-IDS-2017")
    print("=" * 78)
    d17 = _BACKEND_DIR / "data" / "cicids2017"
    total17: Counter = Counter()
    for p in sorted(d17.glob("*.csv")):
        size_mb = p.stat().st_size / (1024 * 1024)
        labels = _read_label_counts(p)
        n_rows = sum(labels.values())
        print(f"\n  {p.name}  ({size_mb:.1f} MB, {n_rows:,} rows)")
        for lab, n in labels.most_common(10):
            safe_lab = lab.encode("ascii", errors="replace").decode("ascii")
            print(f"      {safe_lab:<35} {n:>10,}")
        total17.update(labels)
    print()
    print("  CIC-IDS-2017 TOTAL by class:")
    for lab, n in total17.most_common():
        safe_lab = lab.encode("ascii", errors="replace").decode("ascii")
        marker = "  ATTACK" if lab != "BENIGN" else "  benign"
        print(f"    {safe_lab:<35} {n:>10,}{marker}")
    n17_total = sum(total17.values())
    n17_attack = sum(n for lab, n in total17.items() if lab != "BENIGN")
    n17_benign = total17.get("BENIGN", 0)
    print(f"    TOTAL: {n17_total:,}    attack: {n17_attack:,}    benign: {n17_benign:,}")

    print()
    print("=" * 78)
    print(" CIC-IDS-2018")
    print("=" * 78)
    d18 = _BACKEND_DIR / "data" / "cicids2018"
    total18: Counter = Counter()
    for p in sorted(d18.glob("*.csv")):
        size_mb = p.stat().st_size / (1024 * 1024)
        labels = _read_label_counts(p)
        n_rows = sum(labels.values())
        print(f"\n  {p.name}  ({size_mb:.1f} MB, {n_rows:,} rows)")
        for lab, n in labels.most_common(10):
            safe_lab = lab.encode("ascii", errors="replace").decode("ascii")
            print(f"      {safe_lab:<35} {n:>10,}")
        total18.update(labels)
    print()
    print("  CIC-IDS-2018 TOTAL by class:")
    for lab, n in total18.most_common():
        safe_lab = lab.encode("ascii", errors="replace").decode("ascii")
        marker = "  ATTACK" if lab != "BENIGN" else "  benign"
        print(f"    {safe_lab:<35} {n:>10,}{marker}")
    n18_total = sum(total18.values())
    n18_attack = sum(n for lab, n in total18.items() if lab != "BENIGN")
    n18_benign = total18.get("BENIGN", 0)
    print(f"    TOTAL: {n18_total:,}    attack: {n18_attack:,}    benign: {n18_benign:,}")

    print()
    print("=" * 78)
    print(" HOME CAPTURES")
    print("=" * 78)
    dh = _BACKEND_DIR / "data" / "home_capture"
    total_home = 0
    for p in sorted(dh.glob("*.csv")):
        size_mb = p.stat().st_size / (1024 * 1024)
        try:
            df = pd.read_csv(p, low_memory=False)
            if "__src_ip" in df.columns and pd.isna(df["__src_ip"].iloc[-1]):
                df = df.iloc[:-1]
            print(f"\n  {p.name}  ({size_mb:.1f} MB, {len(df):,} rows)")
            if "__timestamp_ms" in df.columns and len(df) > 0:
                ts = df["__timestamp_ms"].astype("int64")
                t0 = pd.to_datetime(ts.min(), unit="ms")
                t1 = pd.to_datetime(ts.max(), unit="ms")
                span = (ts.max() - ts.min()) / 1000 / 3600
                print(f"    time:  {t0} -> {t1}  ({span:.2f} h)")
            total_home += len(df)
        except Exception as e:
            print(f"\n  {p.name}  ERROR: {e}")

    print()
    print("=" * 78)
    print(" COMPOSITION SUMMARY")
    print("=" * 78)
    combined: Counter = Counter()
    for c in (total17, total18):
        for k, v in c.items():
            combined[k] += v
    print(f"  Available raw:")
    print(f"    CIC-IDS-2017:  attack={n17_attack:>9,}  benign={n17_benign:>9,}")
    print(f"    CIC-IDS-2018:  attack={n18_attack:>9,}  benign={n18_benign:>9,}")
    print(f"    Home benign:   {total_home:>32,}")
    print(f"    TOTAL ATTACK:  {n17_attack + n18_attack:,}")
    print(f"    TOTAL BENIGN:  {n17_benign + n18_benign + total_home:,}")
    print()
    print(f"  Per-class attack volumes (combined 2017+2018):")
    for lab, n in combined.most_common():
        if lab == "BENIGN":
            continue
        safe_lab = lab.encode("ascii", errors="replace").decode("ascii")
        print(f"    {safe_lab:<35} {n:>10,}")

    print()
    print("  PROPOSED Track D mix (cap attack=30k/class, cic-benign=60k, home=ALL):")
    n_attack_train = 0
    n_benign_train = min(combined.get("BENIGN", 0), 60_000) + total_home
    for lab, n in combined.most_common():
        if lab == "BENIGN":
            continue
        safe_lab = lab.encode("ascii", errors="replace").decode("ascii")
        kept = min(n, 30_000)
        n_attack_train += kept
        print(f"    {safe_lab:<35} have {n:>10,}  take {kept:>9,}")
    print(f"    {'cicids_benign':<35} have {combined.get('BENIGN', 0):>10,}  take {min(combined.get('BENIGN', 0), 60_000):>9,}")
    print(f"    {'home_benign':<35} have {total_home:>10,}  take {total_home:>9,}")
    total_train = n_attack_train + n_benign_train
    print(f"\n  TRAINING SET TOTAL: {total_train:,}")
    print(f"    Attack: {n_attack_train:,}")
    print(f"    Benign: {n_benign_train:,}")
    print(f"    A/B ratio: {n_attack_train / max(1, n_benign_train):.2f}")


if __name__ == "__main__":
    main()
