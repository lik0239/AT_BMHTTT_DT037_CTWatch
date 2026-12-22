"""Lập kế hoạch lấy mẫu: chốt các đoạn index cố định trên từng CT log.

CT log là append-only nên một khi đã chốt (log, start, end) thì ai chạy lại
cũng tải được đúng những entry đó. Script này chỉ chạy MỘT lần; kết quả
configs/sample.json được commit và dùng cho mọi lần tải sau.

    python scripts/plan_sample.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.ctlog import CTLog  # noqa: E402

DEFAULT_LOGS = ["Google Argon2026h2", "Cloudflare Nimbus2026", "Sectigo Elephant2026h2"]
# Lùi về quá khứ so với STH hiện tại: 3 đoạn cách nhau vài giờ để giảm tương quan thời điểm
DEFAULT_OFFSETS = [3_000_000, 1_500_000, 200_000]


def find_log(log_list: dict, wanted: str) -> dict:
    key = wanted.lower()
    for op in log_list["operators"]:
        for lg in op.get("logs", []):
            if key in lg["description"].lower() or key == lg["url"].lower():
                return {**lg, "operator": op["name"]}
    raise SystemExit(f"Không tìm thấy log '{wanted}' trong log_list")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log-list", default=ROOT / "data/raw/log_list_v3.json", type=Path)
    ap.add_argument("--logs", nargs="+", default=DEFAULT_LOGS, help="description (một phần) hoặc URL của log")
    ap.add_argument("--offsets", nargs="+", type=int, default=DEFAULT_OFFSETS)
    ap.add_argument("--segment-size", type=int, default=10_000)
    ap.add_argument("--tag", default="s", help="tiền tố id đoạn, ví dụ 's' -> argon2026h2-s1, 'dev' -> argon2026h2-dev1")
    ap.add_argument("--out", default=ROOT / "configs/sample.json", type=Path)
    ap.add_argument("--force", action="store_true", help="ghi đè kế hoạch đã có")
    args = ap.parse_args()

    if args.out.exists() and not args.force:
        raise SystemExit(f"{args.out} đã tồn tại – kế hoạch đã chốt. Dùng --force nếu thật sự muốn lập lại.")

    raw = args.log_list.read_bytes()
    log_list = json.loads(raw)
    plan = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "log_list": {
            "file": args.log_list.relative_to(ROOT).as_posix(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "version": log_list.get("version"),
            "log_list_timestamp": log_list.get("log_list_timestamp"),
        },
        "segment_size": args.segment_size,
        "logs": [],
    }
    for wanted in args.logs:
        meta = find_log(log_list, wanted)
        state = next(iter(meta.get("state", {})), "?")
        if state not in ("usable", "qualified", "readonly"):
            raise SystemExit(f"Log {meta['description']} ở trạng thái '{state}', không dùng được")
        sth = CTLog(meta["description"], meta["url"]).get_sth()
        short = meta["description"].split()[-1].lower()  # "Google Argon2026h2" -> "argon2026h2"
        segments = []
        for i, off in enumerate(sorted(args.offsets, reverse=True), 1):
            start = sth["tree_size"] - off
            if start < 0:
                raise SystemExit(f"Offset {off} vượt kích thước log {meta['description']}")
            segments.append({"id": f"{short}-{args.tag}{i}", "start": start, "end": start + args.segment_size - 1})
        plan["logs"].append(
            {
                "name": meta["description"],
                "operator": meta["operator"],
                "url": meta["url"],
                "log_id": meta["log_id"],
                "state": state,
                "sth_at_plan": sth,
                "segments": segments,
            }
        )
        print(f"{meta['description']:35} tree_size={sth['tree_size']:,}  segments={[s['start'] for s in segments]}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Đã ghi {args.out}")


if __name__ == "__main__":
    main()
