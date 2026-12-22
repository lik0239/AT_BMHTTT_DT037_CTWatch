"""Metric xếp hạng cho cảnh báo theo tên miền đăng ký."""

from __future__ import annotations

import hashlib

import numpy as np
import pandas as pd

KS = (25, 50, 100, 200)


def _tiebreak(domains: pd.Series) -> np.ndarray:
    # phá hòa điểm bằng băm cố định – tránh thiên vị thứ tự chữ cái hay thứ tự chèn
    return domains.map(lambda d: int(hashlib.sha1(d.encode()).hexdigest()[:8], 16)).to_numpy()


def ranked(alerts: pd.DataFrame, positives: set[str]) -> pd.DataFrame:
    r = alerts[["registered_domain", "score"]].copy()
    r["tb"] = _tiebreak(r["registered_domain"]) if len(r) else []
    r = r.sort_values(["score", "tb"], ascending=[False, True]).reset_index(drop=True)
    r["y"] = r["registered_domain"].isin(positives).astype(int)
    return r


def average_precision(y_ranked: np.ndarray, n_pos: int) -> float:
    if n_pos == 0:
        return float("nan")
    hits = np.cumsum(y_ranked)
    prec = hits / np.arange(1, len(y_ranked) + 1)
    return float((prec * y_ranked).sum() / n_pos)


def evaluate(alerts: pd.DataFrame, positives: set[str], tau: float | None = None) -> dict:
    r = ranked(alerts, positives)
    y = r["y"].to_numpy()
    m = {"alerts": len(r), "positives": len(positives), "AP": average_precision(y, len(positives))}
    for k in KS:
        m[f"P@{k}"] = float(y[:k].sum() / k)
        m[f"R@{k}"] = float(y[:k].sum() / len(positives))
    m["recall_any"] = float(y.sum() / len(positives))
    if tau is not None:
        sel = r["score"] >= tau
        tp = int(r.loc[sel, "y"].sum())
        m.update(
            tau=tau, alerts_at_tau=int(sel.sum()), TP_at_tau=tp, FP_at_tau=int(sel.sum()) - tp,
            precision_at_tau=tp / max(int(sel.sum()), 1), recall_at_tau=tp / len(positives),
        )
        m["F1_at_tau"] = 2 * m["precision_at_tau"] * m["recall_at_tau"] / max(m["precision_at_tau"] + m["recall_at_tau"], 1e-12)
    return m


def best_threshold(alerts: pd.DataFrame, positives: set[str]) -> float:
    """Ngưỡng tối đa F1 – chỉ được gọi trên tập dev."""
    r = ranked(alerts, positives)
    if r.empty:
        return 1.0
    best, best_f1 = 1.0, -1.0
    for t in sorted(r["score"].unique()):
        sel = r["score"] >= t
        tp = r.loc[sel, "y"].sum()
        p, rc = tp / sel.sum(), tp / len(positives)
        f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
        if f1 > best_f1:
            best, best_f1 = float(t), f1
    return best


def bootstrap_ap_diff(items_a: pd.DataFrame, items_b: pd.DataFrame, n: int = 1000, seed: int = 0) -> tuple[float, float, float]:
    """Khoảng tin cậy 95% của AP(a) - AP(b) bằng bootstrap trên tập đơn vị đánh giá.

    items_*: mọi tên miền đăng ký của tập đánh giá với cột score (0 nếu không cảnh báo) và y.
    Hai phương pháp được lấy mẫu lại CÙNG chỉ số (bootstrap ghép cặp).
    """
    rng = np.random.default_rng(seed)
    key = items_a["registered_domain"].to_numpy()
    b = items_b.set_index("registered_domain").loc[key]
    sa, sb = items_a["score"].to_numpy(), b["score"].to_numpy()
    y = items_a["y"].to_numpy()
    tb = _tiebreak(items_a["registered_domain"])

    def ap(s, yy, t):
        o = np.lexsort((t, -s))
        return average_precision(yy[o], int(yy.sum()))

    diffs = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        diffs.append(ap(sa[i], y[i], tb[i]) - ap(sb[i], y[i], tb[i]))
    point = ap(sa, y, tb) - ap(sb, y, tb)
    lo, hi = np.percentile(diffs, [2.5, 97.5])
    return float(point), float(lo), float(hi)
