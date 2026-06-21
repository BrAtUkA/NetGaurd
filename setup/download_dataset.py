# NetGuard - Dataset Downloader
# Downloads CICIDS2017 (training) and CIC-IDS2018 (cross-year evaluation)
# Run after placing kaggle.json in C:/Users/<you>/.kaggle/kaggle.json

import sys
import zipfile
from pathlib import Path

BASE_DATA_DIR = Path(__file__).parent.parent / "backend" / "data"

DATASETS = [
    {
        "slug": "chethuhn/network-intrusion-dataset",
        "name": "CICIDS2017 (training set)",
        "subdir": "cicids2017",
        "compressed_size": "~900 MB",
        "extracted_size": "~2.5 GB",
    },
    {
        "slug": "solarmainframe/ids-intrusion-csv",
        "name": "CIC-IDS2018 (cross-year evaluation set)",
        "subdir": "cicids2018",
        "compressed_size": "~2.3 GB",
        "extracted_size": "~6.9 GB",
    },
]


def check_kaggle_credentials():
    kaggle_json = Path.home() / ".kaggle" / "kaggle.json"
    if not kaggle_json.exists():
        print("ERROR: Kaggle API key not found.")
        print("  1. Go to https://www.kaggle.com/settings")
        print("  2. Scroll to 'API' section -> click 'Create New Token'")
        print(f"  3. Save the downloaded kaggle.json to: {kaggle_json}")
        sys.exit(1)
    print(f"[OK] Kaggle credentials found at {kaggle_json}")


def download_one(api, dataset, dest_dir):
    slug = dataset["slug"]
    dest_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"[*] Downloading {dataset['name']}")
    print(f"    Slug    : {slug}")
    print(f"    Dest    : {dest_dir}")
    print(f"    Size    : {dataset['compressed_size']} compressed / {dataset['extracted_size']} extracted")
    print(f"{'='*60}")

    try:
        api.dataset_download_files(
            slug,
            path=str(dest_dir),
            unzip=False,
            quiet=False,
        )
    except Exception as e:
        if "403" in str(e):
            print(f"\nERROR: 403 Forbidden for {slug}")
            print("  You need to accept the dataset license on Kaggle first.")
            print(f"  Visit: https://www.kaggle.com/datasets/{slug}")
            print("  Click the download button there, accept any rules, then re-run.")
            return False
        raise

    zips = list(dest_dir.glob("*.zip"))
    if not zips:
        print("ERROR: No zip file found after download.")
        return False

    zip_path = zips[0]
    print(f"\n[*] Extracting {zip_path.name} ...")
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.namelist()
        for i, member in enumerate(members):
            zf.extract(member, dest_dir)
            if i % 10 == 0:
                print(f"    {i+1}/{len(members)} files...", end="\r")

    print(f"\n[OK] Extracted to {dest_dir}")
    zip_path.unlink()
    print("[OK] Zip removed.")

    csv_files = list(dest_dir.rglob("*.csv")) + list(dest_dir.rglob("*.parquet"))
    print(f"[OK] {len(csv_files)} data file(s):")
    for f in sorted(csv_files):
        size_mb = f.stat().st_size / (1024 * 1024)
        print(f"    {f.name:55s}  {size_mb:8.1f} MB")
    return True


def download_all():
    import kaggle
    kaggle.api.authenticate()

    results = {}
    for dataset in DATASETS:
        dest = BASE_DATA_DIR / dataset["subdir"]
        results[dataset["name"]] = download_one(kaggle.api, dataset, dest)

    print(f"\n{'='*60}")
    print("DOWNLOAD SUMMARY")
    print(f"{'='*60}")
    for name, ok in results.items():
        status = "OK" if ok else "FAILED"
        print(f"  [{status:^6}] {name}")
    print(f"\nData root: {BASE_DATA_DIR}")


if __name__ == "__main__":
    check_kaggle_credentials()
    download_all()
