"""Giao diện Streamlit chạy không lỗi và có tab S-AES đọc kết quả thật."""
from pathlib import Path

import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = Path(__file__).resolve().parents[1] / "app.py"


def test_app_renders_with_saes_tab():
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    assert not at.exception, at.exception
    labels = [t.label for t in at.tabs]
    assert any("S-AES" in lb for lb in labels)
    assert not any(lb.startswith("🧠 Track A") for lb in labels)
    subheaders = [h.value for h in at.subheader]
    assert any("Brute-Force" in h for h in subheaders)
    metrics = {m.label: m.value for m in at.metric}
    assert metrics.get("Ciphertext tính được") == "0x0738"
