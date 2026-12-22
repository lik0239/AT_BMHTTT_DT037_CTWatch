"""Chạy các phương pháp trên luồng CT THẬT (không chèn mẫu) và lập hàng đợi duyệt.

    python scripts/real_stream_queue.py

Ghi results/review_queue.csv: mỗi tên miền đăng ký bị ít nhất một phương pháp cảnh báo
(ở ngưỡng tau chọn trên dev), kèm điểm/lý do của từng phương pháp. Cột label và
fp_category do người duyệt điền (qua app/review_app.py) rồi lưu ở results/labels.csv.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.detect import CTWatchConfig, baseline, ctwatch, group_alerts, load_brands  # noqa: E402

METHODS = {
    "baseline": lambda n, b: baseline(n, b),
    "ctwatch": lambda n, b: ctwatch(n, b),
    "abl_no_shortguard": lambda n, b: ctwatch(n, b, CTWatchConfig(short_guard=False)),
}


def main() -> None:
    brands = load_brands(ROOT / "configs/brands.json")
    taus = json.loads((ROOT / "results/stats.json").read_text(encoding="utf-8"))["taus_from_dev"]
    frames = []
    for run in ("run1", "run2", "run3"):
        names = pd.read_parquet(ROOT / f"data/processed/names_{run}.parquet")
        for m, fn in METHODS.items():
            g = group_alerts(fn(names, brands), names)
            g = g[g["score"] >= taus[m]]
            frames.append(g.assign(run=run, method=m))
    al = pd.concat(frames, ignore_index=True)
    al.to_csv(ROOT / "results/real_alerts_all.csv", index=False, encoding="utf-8")

    wide = al.pivot_table(index="registered_domain", columns="method", values="score", aggfunc="max")
    info = al.sort_values("score", ascending=False).drop_duplicates("registered_domain").set_index("registered_domain")
    q = info[["brand", "reason", "example_fqdn", "n_fqdn", "first_ct_ms", "run"]].join(wide.add_prefix("score_"))
    q = q.sort_values([c for c in ("score_ctwatch", "score_baseline") if c in q], ascending=False, na_position="last")
    q.reset_index().to_csv(ROOT / "results/review_queue.csv", index=False, encoding="utf-8")
    print(al.groupby(["method", "run"]).size().unstack())
    print(f"Hàng đợi duyệt: {len(q)} tên miền -> results/review_queue.csv")


if __name__ == "__main__":
    main()
