# DT037 – Giám sát chứng thư WebPKI và phát hiện domain look-alike (CTWatch)

- Sinh viên: **Hà Chí Hân** – MSSV **1150080014** – Lớp **11_ĐH_CNPM1**
- Học phần: An toàn và bảo mật hệ thống thông tin – Bài tập lớn, mã đề **DT037**
- Bài báo nền: K. Grindal, M. Mueller, V. Srivastava, *Non-governmental governance of trust on the internet: WebPKI as public good*, Journal of Cybersecurity 11(1), tyaf018, 2025. DOI [10.1093/cybsec/tyaf018](https://doi.org/10.1093/cybsec/tyaf018)
- Dữ liệu: [Google CT log list v3](https://www.gstatic.com/ct/log_list/v3/log_list.json) + entry tải từ các log qua API RFC 6962

CTWatch đọc thụ động chứng thư mới cấp trong Certificate Transparency log, chuẩn hóa tên miền và cảnh báo
tên miền giả mạo thương hiệu (typo, homoglyph Unicode, dấu tiếng Việt, ghép từ, giả subdomain, đổi TLD).

## Cấu trúc

```
ctwatch/            thư viện
  ctlog.py          client RFC 6962 (get-sth/get-entries, retry/backoff) + phân tích entry cert/precert
  normalize.py      chuẩn hóa tên miền (wildcard, punycode, eTLD+1 theo PSL đóng gói) + gộp trùng
  skeleton.py       skeleton thị giác (UTS #39 confusables, dấu tiếng Việt, rn->m, 0->o...)
  detect.py         baseline (Damerau–Levenshtein ASCII) và CTWatch (+ cấu hình ablation), gom theo eTLD+1
  synth.py          sinh mẫu giả mạo tổng hợp có nhãn (seed cố định, chỉ sinh chuỗi)
  metrics.py        AP, P@k, R@k, ngưỡng tối ưu F1 trên dev, bootstrap ghép cặp
scripts/
  plan_sample.py    chốt đoạn lấy mẫu -> configs/sample.json, configs/dev.json
  fetch_sample.py   tải entry -> data/raw/certs*/<segment>.parquet + manifest.json
  build_names.py    chuẩn hóa/gộp trùng theo lần chạy -> data/processed/names_<run>.parquet
  run_experiments.py  ma trận thí nghiệm dữ liệu tổng hợp (dev + 3 run, ablation)
  real_stream_queue.py  cảnh báo trên luồng thật -> results/review_queue.csv
  eval_real.py      precision@k trên luồng thật theo nhãn results/labels.csv, phân loại FP
  eda.py            EDA + tái lập chọn lọc phép đo tập trung CA của bài báo
  monitor.py        giám sát trực tiếp một log, đo time-to-alert
app/review_app.py   giao diện duyệt cảnh báo (Streamlit)
configs/            brands.json (38 thương hiệu + allowlist), sample.json, dev.json
tests/              unit/negative test (pytest)
results/            CSV/JSON kết quả + figures/*.png
```

## Chạy lại từ đầu

Yêu cầu: Python 3.14 (đã thử trên Windows 11), Internet để tải entry CT.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.lock.txt
pytest -q                                   # 12 test

python scripts/fetch_sample.py                                              # 90 000 entry (~4 phút)
python scripts/fetch_sample.py --config configs/dev.json --out-dir data/raw/certs_dev   # 15 000 entry dev
python scripts/build_names.py
python scripts/run_experiments.py           # ~1 phút
python scripts/real_stream_queue.py
python scripts/eval_real.py
python scripts/eda.py
python scripts/monitor.py --log "Sectigo Elephant2026h2" --minutes 10      # tùy chọn: đo trực tiếp
streamlit run app/review_app.py             # giao diện duyệt
```

Không chạy lại `plan_sample.py`. Các đoạn index trong `configs/*.json` đã được chốt, và vì CT log chỉ ghi thêm
nên ai tải lại cũng nhận đúng dữ liệu đó. Có thể kiểm chứng bằng `entries_sha256` trong `data/raw/certs*/manifest.json`.
Các lần chạy dùng seed cố định: dev=100, run1=1, run2=2, run3=3.

## Kết quả chính

| | Baseline | CTWatch |
|---|---|---|
| AP – dữ liệu tổng hợp (mean ± std, 3 run) | 0,368 ± 0,001 | **0,906 ± 0,008** |
| F1 tại τ chọn trên dev | 0,533 | **0,911** |
| P@10 trên luồng CT thật (strict / lenient) | 0,0 / 0,2 | **0,8 / 0,9** |
| Thông lượng (fqdn/s) | ~289 000 | ~16 000 |

Chênh lệch AP giữa CTWatch và baseline là +0,508, CI95 bootstrap [0,468; 0,547]. Chi tiết xem `results/` và báo cáo.

## Ràng buộc an toàn

- Chỉ đọc dữ liệu công khai (CT log), không quét hay truy cập các tên miền nghi vấn.
- Mẫu giả mạo tổng hợp chỉ là chuỗi ký tự: không đăng ký tên miền, không xin chứng thư.
- `results/labels.csv` được gán chỉ dựa trên tên miền. `suspicious` nghĩa là "đáng chuyển điều tra", không phải kết luận lừa đảo.
