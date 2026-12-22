"""Smoke test giao diện duyệt (cần results/review_queue.csv đã được sinh)."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(not (ROOT / "results/review_queue.csv").exists(), reason="chưa chạy real_stream_queue.py")
def test_review_app_renders():
    at = AppTest.from_file(str(ROOT / "app/review_app.py"), default_timeout=60).run()
    assert not at.exception
    assert len(at.tabs) == 2
    assert at.metric[0].label == "Cảnh báo đang xem"
