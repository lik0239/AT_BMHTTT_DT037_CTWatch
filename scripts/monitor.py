"""Giám sát trực tiếp một CT log và đo time-to-alert.

    python scripts/monitor.py --log "Sectigo Elephant2026h2" --minutes 10

Mỗi vòng: get-sth -> nếu cây lớn thêm thì tải các entry mới -> chuẩn hóa -> chạy CTWatch.
Với mọi entry ghi lại:
  ct_ts        thời điểm log cấp SCT (timestamp trong entry)
  seen_at      lúc monitor tải được entry (đã xuất hiện trong STH)
  scored_at    lúc chấm điểm xong
=> độ trễ = scored_at - ct_ts = (log công bố + chu kỳ poll) + (xử lý).
Kết quả: results/monitor_<log>.csv (từng entry) và results/monitor_<log>.json (thống kê).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.ctlog import CTLog, CTLogError, parse_entry  # noqa: E402
from ctwatch.detect import ctwatch, group_alerts, load_brands  # noqa: E402
from ctwatch.normalize import build_names  # noqa: E402


def find_url(name: str) -> str:
    ll = json.loads((ROOT / "data/raw/log_list_v3.json").read_text(encoding="utf-8"))
    for op in ll["operators"]:
        for lg in op.get("logs", []):
            if name.lower() in lg["description"].lower():
                return lg["url"]
    raise SystemExit(f"Không thấy log {name}")


def fetch_range(log: CTLog, start: int, end: int, workers: int = 4) -> list[tuple[int, dict]]:
    chunks = [(s, min(s + 255, end)) for s in range(start, end + 1, 256)]

    def one(c):
        out, i = [], c[0]
        while i <= c[1]:
            for e in log.get_entries(i, c[1])[: c[1] - i + 1]:
                out.append((i, e))
                i += 1
        return out

    with ThreadPoolExecutor(workers) as ex:
        return [p for part in ex.map(one, chunks) for p in part]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default="Sectigo Elephant2026h2")
    ap.add_argument("--minutes", type=float, default=10)
    ap.add_argument("--poll", type=float, default=10, help="chu kỳ get-sth (giây)")
    ap.add_argument("--max-batch", type=int, default=5000, help="tối đa entry mỗi vòng (tránh tụt hậu vô hạn)")
    args = ap.parse_args()

    brands = load_brands(ROOT / "configs/brands.json")
    tau = json.loads((ROOT / "results/stats.json").read_text(encoding="utf-8"))["taus_from_dev"]["ctwatch"]
    log = CTLog(args.log, find_url(args.log))
    size = log.get_sth()["tree_size"]
    t_end = time.time() + args.minutes * 60
    rows, alerts, rounds, errors = [], [], 0, []
    print(f"Bắt đầu tại tree_size={size:,}; tau={tau}")
    while time.time() < t_end:
        t_poll = time.time()
        try:
            sth = log.get_sth()
        except CTLogError as exc:
            errors.append(str(exc)[:200])
            time.sleep(args.poll)
            continue
        new = sth["tree_size"]
        if new > size:
            start, end = size, min(new - 1, size + args.max_batch - 1)
            try:
                pairs = fetch_range(log, start, end)
            except CTLogError as exc:
                # Một số log trả lỗi tạm thời cho entry vừa công bố (backend chưa đồng bộ) -> thử lại vòng sau
                errors.append(str(exc)[:200])
                print(f"  lỗi tạm thời, thử lại vòng sau: {str(exc)[:100]}")
                time.sleep(args.poll)
                continue
            seen_at = time.time()
            recs = [parse_entry(i, e) for i, e in pairs]
            certs = pd.DataFrame(recs).assign(log=args.log, segment="live")
            names, _ = build_names(certs)
            g = group_alerts(ctwatch(names, brands), names)
            g = g[g["score"] >= tau]
            scored_at = time.time()
            for r in recs:
                rows.append({"index": r["index"], "ct_ts": r["ct_timestamp_ms"] / 1000, "sth_ts": sth["timestamp"] / 1000,
                             "seen_at": seen_at, "scored_at": scored_at, "round": rounds})
            for _, a in g.iterrows():
                alerts.append({**a.to_dict(), "scored_at": scored_at, "time_to_alert_s": scored_at - a["first_ct_ms"] / 1000})
                print(f"  ALERT {a['registered_domain']} ({a['brand']}, {a['score']:.2f}) "
                      f"time-to-alert={scored_at - a['first_ct_ms'] / 1000:.0f}s")
            print(f"vòng {rounds}: +{len(pairs)} entry (lag {new - 1 - end:,}) xử lý {scored_at - seen_at:.2f}s")
            size = end + 1
            rounds += 1
        time.sleep(max(0.0, args.poll - (time.time() - t_poll)))

    short = args.log.split()[-1].lower()
    df = pd.DataFrame(rows)
    df.to_csv(ROOT / f"results/monitor_{short}.csv", index=False)
    pd.DataFrame(alerts).to_csv(ROOT / f"results/monitor_{short}_alerts.csv", index=False, encoding="utf-8")
    lat = df["scored_at"] - df["ct_ts"]
    pub = df["sth_ts"] - df["ct_ts"]
    proc = df["scored_at"] - df["seen_at"]
    q = lambda s: {p: round(float(np.percentile(s, p)), 2) for p in (50, 90, 95, 99)} | {"max": round(float(s.max()), 2)}
    stats = {
        "log": args.log, "minutes": args.minutes, "poll_s": args.poll, "rounds": rounds, "entries": len(df),
        "entries_per_s": round(len(df) / (args.minutes * 60), 2), "alerts": len(alerts),
        "transient_errors": len(errors), "error_samples": errors[:3],
        "latency_ct_to_scored_s": q(lat), "log_publish_lag_ct_to_sth_s": q(pub), "processing_s": q(proc),
    }
    (ROOT / f"results/monitor_{short}.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
