"""Demo nhanh: so sánh baseline và CTWatch trên vài tên miền mẫu (chỉ là chuỗi, không truy cập mạng)."""

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.detect import baseline, ctwatch, load_brands  # noqa: E402
from ctwatch.normalize import normalize_name  # noqa: E402

BRANDS = load_brands(ROOT / "configs/brands.json")

SAMPLES = [
    ("vietcombank.com.vn", "tên miền thật (không được cảnh báo)"),
    ("vietcornbank.com", "rn giả m"),
    ("paypa1.com", "số 1 giả chữ l"),
    ("xn--vietcombnk-6qi.com", "homoglyph: chữ а Cyrillic (dạng punycode trong CT log)"),
    ("vietcombank-login.com", "ghép từ"),
    ("login.shopee.vn.secure-id.xyz", "giả subdomain"),
    ("example.com", "tên miền thường (không được cảnh báo)"),
]

rows = [normalize_name(f) for f, _ in SAMPLES]
names = pd.DataFrame([r for r in rows if r]).assign(first_ct_ms=0)

base = baseline(names, BRANDS).set_index("fqdn")
ctw = ctwatch(names, BRANDS).sort_values("score", ascending=False).drop_duplicates("fqdn").set_index("fqdn")

print(f"{'Tên miền':32} {'Baseline':10} {'CTWatch':22} Ghi chú")
for (raw, note), row in zip(SAMPLES, rows):
    fqdn = row["fqdn"] if row else raw
    b = base.loc[fqdn, "brand"] if fqdn in base.index else "-"
    c = f"{ctw.loc[fqdn, 'brand']} ({ctw.loc[fqdn, 'score']:.2f})" if fqdn in ctw.index else "-"
    print(f"{raw:32} {b:10} {c:22} {note}")
