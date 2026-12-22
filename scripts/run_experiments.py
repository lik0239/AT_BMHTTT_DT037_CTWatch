"""Ma trận thí nghiệm: baseline vs CTWatch (+ ablation) trên dev + 3 lần chạy.

    python scripts/run_experiments.py

Quy trình mỗi lần chạy: tên miền thật của đoạn CT + mẫu giả mạo tổng hợp (seed cố định)
-> chạy từng phương pháp -> gom theo eTLD+1 -> metric. Ngưỡng tau chỉ chọn trên dev.
Kết quả ghi vào results/ (CSV, JSON, hình PNG).
"""

from __future__ import annotations

import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.detect import CTWatchConfig, baseline, ctwatch, group_alerts, load_brands  # noqa: E402
from ctwatch.metrics import KS, best_threshold, bootstrap_ap_diff, evaluate, ranked  # noqa: E402
from ctwatch.synth import ATTACK_TYPES, generate  # noqa: E402

RUN_SEEDS = {"dev": 100, "run1": 1, "run2": 2, "run3": 3}
TEST_RUNS = ["run1", "run2", "run3"]

METHODS = {
    "baseline": lambda n, b: baseline(n, b),
    "ctwatch": lambda n, b: ctwatch(n, b),
    "abl_no_skeleton": lambda n, b: ctwatch(n, b, CTWatchConfig(use_skeleton=False)),
    "abl_no_token": lambda n, b: ctwatch(n, b, CTWatchConfig(use_token=False)),
    "abl_no_subdomain": lambda n, b: ctwatch(n, b, CTWatchConfig(use_subdomain=False)),
    "abl_no_context": lambda n, b: ctwatch(n, b, CTWatchConfig(use_context=False)),
    "abl_no_shortguard": lambda n, b: ctwatch(n, b, CTWatchConfig(short_guard=False)),
}


def with_synthetic(names: pd.DataFrame, brands, seed: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    syn = generate(brands, seed, set(names["registered_domain"]))
    rng = np.random.default_rng(seed)
    lo, hi = names["first_ct_ms"].min(), names["first_ct_ms"].max()
    rows = syn.assign(
        wildcard=False, first_ct_ms=rng.integers(lo, hi + 1, len(syn)), n_certs=1,
        issuer_org="synthetic", log="synthetic", segment="synthetic",
    )[names.columns]
    return pd.concat([names, rows], ignore_index=True), syn


def main() -> None:
    res = ROOT / "results"
    fig_dir = res / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    brands = load_brands(ROOT / "configs/brands.json")

    metrics_rows, type_rows, taus, cost_rows = [], [], {}, []
    items_by_run: dict[str, dict[str, pd.DataFrame]] = {}
    pr_curves: dict[str, pd.DataFrame] = {}

    for run in ["dev"] + TEST_RUNS:
        names = pd.read_parquet(ROOT / f"data/processed/names_{run}.parquet")
        combined, syn = with_synthetic(names, brands, RUN_SEEDS[run])
        syn.to_csv(res / f"synthetic_{run}.csv", index=False, encoding="utf-8")
        pos = set(syn["registered_domain"])
        all_domains = combined["registered_domain"].unique()
        items_by_run[run] = {}
        print(f"[{run}] real fqdn={len(names):,} synthetic={len(syn)} eval units (eTLD+1)={len(all_domains):,}")

        for mname, fn in METHODS.items():
            tracemalloc.start()
            t0 = time.perf_counter()
            alerts = group_alerts(fn(combined, brands), combined)
            dt = time.perf_counter() - t0
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            cost_rows.append({"run": run, "method": mname, "seconds": dt, "fqdn_per_s": len(combined) / dt, "peak_mb": peak / 2**20})
            if run == "dev":
                taus[mname] = best_threshold(alerts, pos)
                continue
            m = evaluate(alerts, pos, taus[mname])
            metrics_rows.append({"run": run, "method": mname, **m})

            sel = alerts[alerts["score"] >= taus[mname]]
            hit = syn.assign(detected=syn["registered_domain"].isin(sel["registered_domain"]))
            hit = hit.merge(sel[["registered_domain", "brand"]], on="registered_domain", how="left")
            hit["brand_ok"] = hit["brand"] == hit["brand_true"]
            for att, g in hit.groupby("attack"):
                type_rows.append({"run": run, "method": mname, "attack": att, "n": len(g), "recall": g["detected"].mean(), "brand_correct": g["brand_ok"].mean()})
            if mname in ("baseline", "ctwatch"):
                alerts.assign(is_synthetic=alerts["registered_domain"].isin(pos)).to_csv(
                    res / f"alerts_{run}_{mname}.csv", index=False, encoding="utf-8")
                hit[~hit["detected"]].to_csv(res / f"missed_{run}_{mname}.csv", index=False, encoding="utf-8")
                items = pd.DataFrame({"registered_domain": all_domains}).merge(
                    alerts[["registered_domain", "score"]], how="left").fillna({"score": 0.0})
                items["y"] = items["registered_domain"].isin(pos).astype(int)
                items_by_run[run][mname] = items
                if run == "run1":
                    pr_curves[mname] = ranked(alerts, pos)

    met = pd.DataFrame(metrics_rows)
    met.to_csv(res / "metrics_runs.csv", index=False)
    cols = ["AP"] + [f"P@{k}" for k in KS] + [f"R@{k}" for k in KS] + ["precision_at_tau", "recall_at_tau", "F1_at_tau", "alerts_at_tau", "FP_at_tau"]
    summ = met.groupby("method", sort=False)[cols].agg(["mean", "std"])
    summ.columns = [f"{a}_{b}" for a, b in summ.columns]
    summ.insert(0, "tau", pd.Series(taus))
    summ.to_csv(res / "summary.csv")
    types = pd.DataFrame(type_rows)
    types.to_csv(res / "per_type_recall_runs.csv", index=False)
    type_summary = types.groupby(["method", "attack"])["recall"].agg(["mean", "std"]).unstack("attack")
    type_summary.to_csv(res / "per_type_recall.csv")
    cost = pd.DataFrame(cost_rows)
    cost.groupby("method", sort=False)[["seconds", "fqdn_per_s", "peak_mb"]].agg(["mean", "std"]).to_csv(res / "cost.csv")

    # Bootstrap ghép cặp trên toàn bộ 3 lần chạy test
    pooled = {m: pd.concat([items_by_run[r][m].assign(registered_domain=r + ":" + items_by_run[r][m]["registered_domain"]) for r in TEST_RUNS], ignore_index=True)
              for m in ("ctwatch", "baseline")}
    point, lo, hi = bootstrap_ap_diff(pooled["ctwatch"], pooled["baseline"], n=1000, seed=0)
    stats = {
        "taus_from_dev": taus,
        "ap_diff_ctwatch_minus_baseline": {"point": point, "ci95": [lo, hi], "bootstrap": 1000, "seed": 0},
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "processor": platform.processor()},
    }
    (res / "stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")

    # Hình 1: đường Precision–Recall (run1)
    plt.figure(figsize=(6, 4.5))
    for mname, r in pr_curves.items():
        hits = r["y"].cumsum().to_numpy()
        n_pos = int(met.loc[(met.run == "run1") & (met.method == mname), "positives"].iloc[0])
        plt.plot(hits / n_pos, hits / np.arange(1, len(r) + 1), label=mname)
    plt.xlabel("Recall"), plt.ylabel("Precision"), plt.title("Precision–Recall (run1)"), plt.grid(alpha=0.3), plt.legend()
    plt.tight_layout(), plt.savefig(fig_dir / "pr_run1.png", dpi=150), plt.close()

    # Hình 2: recall theo kiểu tấn công
    rec = types[types.method.isin(["baseline", "ctwatch"])].groupby(["attack", "method"])["recall"].mean().unstack()
    rec = rec.reindex(ATTACK_TYPES)
    rec.plot.bar(figsize=(7, 4), rot=20)
    plt.ylabel("Recall tại τ (trung bình 3 lần chạy)"), plt.ylim(0, 1.05), plt.grid(axis="y", alpha=0.3)
    plt.tight_layout(), plt.savefig(fig_dir / "recall_by_attack.png", dpi=150), plt.close()

    # Hình 3: ablation – AP trung bình ± độ lệch chuẩn
    ab = met.groupby("method", sort=False)["AP"].agg(["mean", "std"])
    ab.plot.barh(y="mean", xerr="std", legend=False, figsize=(6, 3.5))
    plt.xlabel("Average Precision (mean ± std, 3 runs)"), plt.xlim(0, 1), plt.grid(axis="x", alpha=0.3)
    plt.tight_layout(), plt.savefig(fig_dir / "ablation_ap.png", dpi=150), plt.close()

    pd.set_option("display.width", 200)
    print("\nTau (dev):", {k: round(v, 3) for k, v in taus.items()})
    print(summ[[c for c in summ.columns if c.endswith("_mean") and c.split("_")[0] in ("AP", "P@50", "P@100", "R@200", "precision", "recall", "F1")]].round(3).to_string())
    print("\nRecall theo kiểu tấn công:\n", type_summary["mean"].round(2).to_string())
    print(f"\nAP(ctwatch) - AP(baseline) = {point:.3f}  CI95 [{lo:.3f}, {hi:.3f}]")


if __name__ == "__main__":
    main()
