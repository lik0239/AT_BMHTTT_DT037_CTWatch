"""Đánh giá trên luồng CT thật bằng nhãn của người duyệt (results/labels.csv).

    python scripts/eval_real.py

- precision@k: strict (chỉ 'suspicious') và lenient ('suspicious' + 'unclear');
- precision tại tau cho từng lần chạy (độ ổn định);
- phân loại false positive theo phương pháp + hình results/figures/fp_categories.png.
"""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.metrics import _tiebreak  # noqa: E402

KS = (5, 10, 20, 30)


def main() -> None:
    res = ROOT / "results"
    al = pd.read_csv(res / "real_alerts_all.csv")
    lab = pd.read_csv(res / "labels.csv")
    missing = set(al["registered_domain"]) - set(lab["registered_domain"])
    if missing:
        raise SystemExit(f"{len(missing)} cảnh báo chưa có nhãn, ví dụ: {sorted(missing)[:5]}")
    al = al.merge(lab, on="registered_domain")
    al["strict"] = (al["label"] == "suspicious").astype(int)
    al["lenient"] = al["label"].isin(["suspicious", "unclear"]).astype(int)

    rows, per_run = [], []
    for m, g in al.groupby("method", sort=False):
        g = g.sort_values("score", ascending=False).drop_duplicates("registered_domain")
        g = g.assign(tb=_tiebreak(g["registered_domain"])).sort_values(["score", "tb"], ascending=[False, True])
        r = {"method": m, "alerts": len(g), "suspicious": int(g["strict"].sum()), "unclear": int((g["label"] == "unclear").sum()),
             "benign": int((g["label"] == "benign").sum()),
             "precision_strict": g["strict"].mean(), "precision_lenient": g["lenient"].mean()}
        for k in KS:
            r[f"P@{k}_strict"] = g["strict"].head(k).sum() / k
            r[f"P@{k}_lenient"] = g["lenient"].head(k).sum() / k
        rows.append(r)
        for run, gr in g.groupby("run"):
            per_run.append({"method": m, "run": run, "alerts": len(gr), "precision_strict": gr["strict"].mean(), "precision_lenient": gr["lenient"].mean()})
    out = pd.DataFrame(rows)
    out.to_csv(res / "real_precision.csv", index=False)
    pr = pd.DataFrame(per_run)
    pr.to_csv(res / "real_precision_runs.csv", index=False)

    fp = al[al["label"] == "benign"].drop_duplicates(["method", "registered_domain"])
    cat = fp.groupby(["fp_category", "method"]).size().unstack(fill_value=0)
    cat.to_csv(res / "fp_categories.csv")
    cat.T.plot.barh(stacked=True, figsize=(7.5, 3.6), colormap="tab20")
    plt.xlabel("Số tên miền false positive (3 lần chạy)"), plt.legend(fontsize=7, loc="lower right")
    plt.tight_layout(), plt.savefig(res / "figures/fp_categories.png", dpi=150), plt.close()

    pd.set_option("display.width", 200)
    print(out.round(3).to_string(index=False))
    print("\nTheo lần chạy:\n", pr.groupby("method")[["precision_strict", "precision_lenient"]].agg(["mean", "std"]).round(3).to_string())
    print("\nFP categories:\n", cat.to_string())


if __name__ == "__main__":
    main()
