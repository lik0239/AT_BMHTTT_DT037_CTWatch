"""Tải các đoạn entry đã chốt trong configs/sample.json, lưu Parquet + manifest.

    python scripts/fetch_sample.py                 # tải mọi đoạn còn thiếu
    python scripts/fetch_sample.py --only argon2026h2-s1
    python scripts/fetch_sample.py --limit 500     # chạy thử nhanh (ghi vào thư mục _smoke)

Mỗi đoạn ghi ra data/raw/certs/<segment>.parquet. manifest.json lưu số bản ghi,
số lỗi phân tích, khoảng thời gian CT và hai checksum:
- entries_sha256: băm byte gốc của entry theo thứ tự index (không phụ thuộc thư viện);
- file_sha256: băm file Parquet (có thể khác nếu đổi phiên bản pyarrow).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from tqdm import tqdm

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.ctlog import CTLog, entry_digest, parse_entry  # noqa: E402

CHUNK = 512  # mỗi worker tải tuần tự một khối index liên tục


def fetch_chunk(log: CTLog, start: int, end: int, pbar: tqdm) -> list[tuple[int, dict]]:
    out, i = [], start
    while i <= end:
        taken = log.get_entries(i, end)[: end - i + 1]
        for e in taken:
            out.append((i, e))
            i += 1
        pbar.update(len(taken))
    return out


def fetch_segment(log: CTLog, seg: dict, workers: int) -> tuple[list[dict], str]:
    start, end = seg["start"], seg["end"]
    chunks = [(s, min(s + CHUNK - 1, end)) for s in range(start, end + 1, CHUNK)]
    with tqdm(total=end - start + 1, desc=seg["id"], unit="entry") as pbar, ThreadPoolExecutor(workers) as ex:
        parts = list(ex.map(lambda c: fetch_chunk(log, c[0], c[1], pbar), chunks))
    pairs = [p for part in parts for p in part]
    pairs.sort(key=lambda p: p[0])
    if [p[0] for p in pairs] != list(range(start, end + 1)):
        raise RuntimeError(f"{seg['id']}: thiếu hoặc trùng index sau khi tải")
    h = hashlib.sha256()
    for _, e in pairs:
        h.update(entry_digest(e))
    return [parse_entry(i, e) for i, e in pairs], h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=ROOT / "configs/sample.json", type=Path)
    ap.add_argument("--out-dir", default=ROOT / "data/raw/certs", type=Path)
    ap.add_argument("--only", nargs="*", help="chỉ tải các segment id này")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, help="chỉ tải N entry đầu mỗi đoạn (chạy thử)")
    ap.add_argument("--force", action="store_true", help="tải lại cả đoạn đã có")
    args = ap.parse_args()

    plan = json.loads(args.config.read_text(encoding="utf-8"))
    out_dir = args.out_dir / "_smoke" if args.limit else args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    (ROOT / "logs").mkdir(exist_ok=True)
    log_file = ROOT / "logs" / f"fetch_{datetime.now():%Y%m%d_%H%M%S}.log"
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(log_file, encoding="utf-8"), logging.StreamHandler()],
    )
    manifest_path = out_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    manifest.setdefault("config_sha256", hashlib.sha256(args.config.read_bytes()).hexdigest())
    manifest.setdefault("segments", {})

    for lg in plan["logs"]:
        log = CTLog(lg["name"], lg["url"])
        for seg in lg["segments"]:
            if args.only and seg["id"] not in args.only:
                continue
            seg = dict(seg)
            if args.limit:
                seg["end"] = min(seg["end"], seg["start"] + args.limit - 1)
            path = out_dir / f"{seg['id']}.parquet"
            if path.exists() and not args.force:
                logging.info("Bỏ qua %s (đã có)", seg["id"])
                continue
            t0 = time.time()
            records, entries_sha = fetch_segment(log, seg, args.workers)
            df = pd.DataFrame(records)
            df.insert(0, "log", lg["name"])
            df.insert(1, "segment", seg["id"])
            df.to_parquet(path, index=False)
            ok = df[df["parse_error"].isna()]
            ts = pd.to_datetime(df["ct_timestamp_ms"], unit="ms", utc=True)
            info = {
                "log": lg["name"],
                "url": lg["url"],
                "start": seg["start"],
                "end": seg["end"],
                "rows": len(df),
                "parse_errors": int(df["parse_error"].notna().sum()),
                "precert_ratio": round(float((df["entry_type"] == "precert").mean()), 4),
                "unique_dns_names": int(ok["dns_names"].explode().nunique()),
                "ct_time_min": ts.min().isoformat(),
                "ct_time_max": ts.max().isoformat(),
                "entries_sha256": entries_sha,
                "file": path.name,
                "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "seconds": round(time.time() - t0, 1),
            }
            manifest["segments"][seg["id"]] = info
            manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
            logging.info("%s: %s", seg["id"], json.dumps(info, ensure_ascii=False))

    logging.info("Xong. Manifest: %s", manifest_path)


if __name__ == "__main__":
    main()
