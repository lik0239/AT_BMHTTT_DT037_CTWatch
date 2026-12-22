"""Chuẩn hóa + gộp trùng tên miền cho từng lần chạy.

    python scripts/build_names.py

Lần chạy (run): dev = các đoạn devN (chỉ dùng chỉnh ngưỡng); run1/run2/run3 = đoạn s1/s2/s3
của cả 3 log. Kết quả: data/processed/names_<run>.parquet và results/data_stats.json.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.normalize import build_names  # noqa: E402

RUNS = {
    "dev": ("data/raw/certs_dev", "*-dev1.parquet"),
    "run1": ("data/raw/certs", "*-s1.parquet"),
    "run2": ("data/raw/certs", "*-s2.parquet"),
    "run3": ("data/raw/certs", "*-s3.parquet"),
}


def main() -> None:
    out = ROOT / "data/processed"
    out.mkdir(parents=True, exist_ok=True)
    (ROOT / "results").mkdir(exist_ok=True)
    all_stats = {}
    for run, (folder, pattern) in RUNS.items():
        files = sorted((ROOT / folder).glob(pattern))
        if not files:
            raise SystemExit(f"Không có dữ liệu cho {run} ({folder}/{pattern}) – chạy fetch_sample.py trước")
        certs = pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)
        names, stats = build_names(certs)
        stats["segments"] = [f.stem for f in files]
        names.to_parquet(out / f"names_{run}.parquet", index=False)
        all_stats[run] = stats
        print(run, json.dumps({k: v for k, v in stats.items() if k != "segments"}))
    (ROOT / "results/data_stats.json").write_text(json.dumps(all_stats, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
