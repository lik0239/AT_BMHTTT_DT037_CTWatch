"""EDA + tái lập chọn lọc phép đo 'mức tập trung CA' của bài báo (Grindal et al., 2025).

    python scripts/eda.py

Bài báo đo thị phần CA trên 1 triệu URL lấy từ Common Crawl (chứng thư ĐANG DÙNG).
Ở đây đo trên chứng thư MỚI CẤP trong CT log (đã gộp trùng giữa các log) -> hai quần thể khác nhau,
nên so sánh mang tính định hướng. Kết quả: results/eda.json, results/ca_share.csv, figures/ca_share.png.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def hhi(shares: pd.Series) -> float:
    """Herfindahl–Hirschman Index trên thang 0–10 000."""
    return float(((shares * 100) ** 2).sum())


def main() -> None:
    res = ROOT / "results"
    certs = pd.concat([pd.read_parquet(f) for f in sorted((ROOT / "data/raw/certs").glob("*-s?.parquet"))], ignore_index=True)
    ok = certs[certs["parse_error"].isna()].sort_values("ct_timestamp_ms").drop_duplicates("cert_sha256")
    ok = ok.assign(validity_days=(ok["not_after"] - ok["not_before"]).dt.total_seconds() / 86400)

    share_cert = ok["issuer_org"].fillna("(không rõ)").value_counts(normalize=True)
    # theo tên miền đăng ký: mỗi eTLD+1 tính CA của chứng thư đầu tiên thấy -> gần với "website" hơn
    names = pd.concat([pd.read_parquet(ROOT / f"data/processed/names_run{i}.parquet") for i in (1, 2, 3)])
    per_dom = names.sort_values("first_ct_ms").drop_duplicates("registered_domain")
    share_dom = per_dom["issuer_org"].fillna("(không rõ)").value_counts(normalize=True)

    table = pd.DataFrame({"share_by_cert": share_cert, "share_by_registered_domain": share_dom}).fillna(0)
    table = table.sort_values("share_by_cert", ascending=False)
    table.to_csv(res / "ca_share.csv")

    by_log = ok.groupby("log")["issuer_org"].agg(lambda s: s.value_counts(normalize=True).head(3).round(3).to_dict())
    eda = {
        "unique_certs": len(ok),
        "precert_ratio": round(float((ok["entry_type"] == "precert").mean()), 4),
        "san_count": ok["san_count"].describe().round(2).to_dict(),
        "validity_days": ok["validity_days"].describe(percentiles=[0.5, 0.9]).round(1).to_dict(),
        "share_le_by_cert": round(float(share_cert.get("Let's Encrypt", 0)), 4),
        "share_le_by_domain": round(float(share_dom.get("Let's Encrypt", 0)), 4),
        "top5_by_cert": share_cert.head(5).round(4).to_dict(),
        "top5_by_domain": share_dom.head(5).round(4).to_dict(),
        "hhi_by_cert": round(hhi(share_cert), 1),
        "hhi_by_domain": round(hhi(share_dom), 1),
        "n_issuer_orgs": int(ok["issuer_org"].nunique()),
        "top3_by_log": by_log.to_dict(),
        "names_per_run": {r: len(pd.read_parquet(ROOT / f"data/processed/names_{r}.parquet")) for r in ("dev", "run1", "run2", "run3")},
        "tld_top10": names["suffix"].str.split(".").str[-1].value_counts().head(10).to_dict(),
    }
    (res / "eda.json").write_text(json.dumps(eda, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

    top = table.head(8)
    top.plot.barh(figsize=(7, 3.8))
    plt.gca().invert_yaxis(), plt.xlabel("Thị phần"), plt.grid(axis="x", alpha=0.3)
    plt.tight_layout(), plt.savefig(res / "figures/ca_share.png", dpi=150), plt.close()
    print(json.dumps(eda, indent=1, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
