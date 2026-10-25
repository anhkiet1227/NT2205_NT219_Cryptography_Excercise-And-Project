# NT2205_NT219 — Cryptography Exercise and Project

Kho lưu trữ bài tập thực hành hàng tuần và đồ án môn học Mật mã học (NT2205 / NT219).

---

## 📁 Cấu Trúc Thư Mục

- **[`project_code/`](project_code/)**: Đồ án chính — **Hệ thống Phát Hiện Lỗ Hổng Triển Khai AES & TLS Bằng Học Máy / Học Sâu (Track A & B) Kết Hợp LLM Khuyến Nghị Vá Lỗi (Track C)**.
  - **Track A** (`track_a_ml_dl/`): Tích hợp bộ dữ liệu chuẩn Google Wycheproof (`aes_gcm_test.json`, `aes_cbc_pkcs5_test.json`, `aes_eax_test.json`), tiền xử lý 18 đặc trưng mật mã & kênh kề thời gian (TVLA |t|-stat) + chuỗi tín hiệu 64 bước, huấn luyện 3 mô hình ML (Random Forest, HistGBDT, SVM-RBF) và 3 mô hình DL PyTorch (CryptoMLP, Crypto1DCNN, CryptoBiLSTM).
  - **Track B** (`track_b_tls_deployment/`): Triển khai Local TLS/AES Server qua TCP socket (`127.0.0.1`) hỗ trợ 5 kịch bản cấu hình (1 Secure Reference + 4 Vulnerable Implementations: ECB Pattern Leak, CBC Predictable IV, CBC Timing/Padding Oracle, GCM Nonce Reuse) và hệ thống Auditor kiểm định trực tiếp.
  - **Track C** (`track_c_llm_advisor/`): Tự động xây dựng prompt chuẩn NIST SP 800-38A/D, SP 800-52r2, RFC 8446, CWE và gọi LLM (Gemini / OpenAI / Ollama / Expert Engine) để phân tích nguyên nhân toán học và sinh mã nguồn vá lỗi.
  - **Giao diện & Điều khiển**: Hỗ trợ đầy đủ **CLI** (`python cli.py all`) và **Desktop GUI PyQt6** (`python gui_pyqt6.py`).
  - Xem chi tiết tại [project_code/README.md](project_code/README.md).

- **[`weeky_task/`](weeky_task/)**: Mã nguồn các bài tập thực hành từ Tuần 2 đến Tuần 10 (Cổ điển, Mã hóa khối, Chữ ký số, PQC, SHA, HMAC...).
- **[`weekly_report/`](weekly_report/)**: Các báo cáo tiến độ và bài nộp theo từng tuần.

---

## 🚀 Hướng Dẫn Chạy Đồ Án Chính (`project_code`)

```powershell
# Chạy toàn bộ pipeline (Track A -> Track B -> Track C)
python project_code/cli.py all

# Khởi chạy giao diện PyQt6 Desktop GUI
python project_code/gui_pyqt6.py
```
