# Data manifest

| File | Nguồn | Ngày tải | SHA-256 | Ghi chú |
|---|---|---|---|---|
| `raw/log_list_v3.json` | https://www.gstatic.com/ct/log_list/v3/log_list.json | 2026-10-19 | `2200b8218835cb2cf44b27c08d46308e5aba7bf5e66b98ac7c598e5fad0a3988` | version 95.3, log_list_timestamp 2026-10-17T13:37:58Z; 11 operator, 26 log RFC 6962 (21 usable, 2 readonly, 3 retired), 59 tiled log |

Danh sách log chỉ là **metadata** (URL, khóa công khai, trạng thái, khoảng thời gian). Chứng thư thật được tải từ từng log qua API RFC 6962 (`get-sth`, `get-entries`).
