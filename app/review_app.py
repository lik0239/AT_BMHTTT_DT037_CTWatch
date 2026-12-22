"""Giao diện duyệt cảnh báo cho người phân tích.

    streamlit run app/review_app.py

Tab 1: hàng đợi cảnh báo (lọc theo phương pháp, thương hiệu, điểm, trạng thái nhãn) và gán nhãn.
Tab 2: kết quả thực nghiệm (bảng tổng hợp + hình).
Nhãn lưu vào results/labels.csv – cùng file mà scripts/eval_real.py dùng.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
LABELS = RES / "labels.csv"
LABEL_OPTS = ["", "suspicious", "unclear", "benign"]
FP_OPTS = ["", "brand_owned", "other_company", "dictionary_collision", "short_brand_noise", "random_hex", "random_words",
           "folding_artifact", "service_subdomain", "user_named_service", "content_reference", "ct_monitoring_test", "other"]

st.set_page_config(page_title="CTWatch – duyệt cảnh báo", layout="wide")
st.title("CTWatch – giám sát CT log & domain look-alike")


@st.cache_data
def load_queue() -> pd.DataFrame:
    q = pd.read_csv(RES / "review_queue.csv")
    q["first_seen_utc"] = pd.to_datetime(q["first_ct_ms"], unit="ms", utc=True).dt.strftime("%Y-%m-%d %H:%M:%S")
    return q


def load_labels() -> pd.DataFrame:
    if LABELS.exists():
        return pd.read_csv(LABELS, dtype=str).fillna("")
    return pd.DataFrame(columns=["registered_domain", "label", "fp_category", "note"])


tab_q, tab_r = st.tabs(["Hàng đợi cảnh báo", "Kết quả thực nghiệm"])

with tab_q:
    q = load_queue()
    labels = load_labels()
    df = q.merge(labels, on="registered_domain", how="left").fillna({"label": "", "fp_category": "", "note": ""})
    score_cols = [c for c in df.columns if c.startswith("score_")]

    c1, c2, c3, c4 = st.columns(4)
    methods = sorted((c.removeprefix("score_") for c in score_cols), key=lambda m: (m != "ctwatch", m != "baseline", m))
    method = c1.selectbox("Phương pháp", methods, index=0)
    brands = c2.multiselect("Thương hiệu", sorted(df["brand"].unique()))
    min_score = c3.slider("Điểm tối thiểu", 0.0, 1.0, 0.0, 0.05)
    status = c4.selectbox("Trạng thái nhãn", ["tất cả", "chưa gán", "suspicious", "unclear", "benign"])

    col = f"score_{method}"
    view = df[df[col].notna() & (df[col] >= min_score)]
    if brands:
        view = view[view["brand"].isin(brands)]
    if status == "chưa gán":
        view = view[view["label"] == ""]
    elif status != "tất cả":
        view = view[view["label"] == status]
    view = view.sort_values(col, ascending=False)

    m1, m2, m3 = st.columns(3)
    m1.metric("Cảnh báo đang xem", len(view))
    m2.metric("Đã gán nhãn", int((view["label"] != "").sum()))
    m3.metric("Suspicious", int((view["label"] == "suspicious").sum()))

    st.dataframe(
        view[["registered_domain", "brand", col, "reason", "example_fqdn", "n_fqdn", "first_seen_utc", "label", "fp_category"]],
        use_container_width=True, hide_index=True, height=380,
    )

    st.subheader("Gán nhãn")
    if view.empty:
        st.info("Không có cảnh báo khớp bộ lọc.")
    else:
        dom = st.selectbox("Tên miền", view["registered_domain"].tolist())
        row = view[view["registered_domain"] == dom].iloc[0]
        st.code(f"{row['example_fqdn']}\nthương hiệu: {row['brand']}  |  lý do: {row['reason']}  |  điểm: {row[col]:.3f}", language="text")
        st.caption("Chỉ đánh giá dựa trên tên miền/chứng thư công khai – không truy cập trang nghi vấn.")
        with st.form("label_form"):
            l1, l2 = st.columns(2)
            lab = l1.selectbox("Nhãn", LABEL_OPTS, index=LABEL_OPTS.index(row["label"]) if row["label"] in LABEL_OPTS else 0)
            fpc = l2.selectbox("Loại false positive (nếu benign)", FP_OPTS,
                               index=FP_OPTS.index(row["fp_category"]) if row["fp_category"] in FP_OPTS else 0)
            note = st.text_input("Ghi chú", row["note"])
            if st.form_submit_button("Lưu nhãn"):
                if not lab:
                    st.error("Chọn nhãn trước khi lưu.")
                else:
                    labels = labels[labels["registered_domain"] != dom]
                    new = pd.DataFrame([{"registered_domain": dom, "label": lab, "fp_category": fpc if lab == "benign" else "", "note": note}])
                    pd.concat([labels, new], ignore_index=True).to_csv(LABELS, index=False, encoding="utf-8")
                    st.success(f"Đã lưu {dom} -> {lab} ({datetime.now(timezone.utc):%H:%M:%S} UTC). Chạy lại scripts/eval_real.py để cập nhật metric.")
                    st.rerun()

with tab_r:
    for title, f in [("Dữ liệu tổng hợp – trung bình 3 lần chạy", "summary.csv"), ("Luồng thật – precision theo nhãn", "real_precision.csv"),
                     ("Recall theo kiểu tấn công", "per_type_recall.csv"), ("Chi phí", "cost.csv")]:
        p = RES / f
        if p.exists():
            st.subheader(title)
            st.dataframe(pd.read_csv(p), use_container_width=True)
    for img in sorted((RES / "figures").glob("*.png")):
        st.image(str(img), caption=img.stem)
