# NT2205_NT219 — Cryptography Exercise and Project

Kho lưu trữ bài tập thực hành hàng tuần và đồ án môn học Mật mã học (**NT2205 / NT219**) — Trường Đại học Công nghệ Thông tin, ĐHQG-HCM (**UIT - VNUHCM**).

- **Học viên thực hiện:** Võ Anh Kiệt (MSHV: `26848109`)

---

## 📁 Cấu Trúc Thư Mục

- **[`project_code/`](project_code/)**: Đồ án chính — **Hệ Thống Phân Tích 10 Lỗ Hổng AES Phổ Biến Bằng ML/DL (Track A), Ứng Dụng Pentest Hệ Thống Đa Ngữ Cảnh PASS/FAIL (Track B) & LLM Security Advisor Qua `.env` (Track C)** trên giao diện **Streamlit**.
  - **Track A (`track_a_ml_dl/`)**: Tải và tích hợp 5 bộ vector kiểm thử chuẩn **Google / C2SP Wycheproof** (`1,635` test vectors từ `aes_gcm_test.json`, `aes_cbc_pkcs5_test.json`, `aes_eax_test.json`, `aes_ccm_test.json`, `aes_cmac_test.json`), xây dựng bộ dữ liệu **4,400 mẫu** (`22` đặc trưng mật mã & kênh kề + chuỗi `64-step` 1D trace) gồm **11 lớp** (**Class 0 `PASS` + 10 lỗ hổng AES phổ biến nhất `FAIL`**). Huấn luyện & kiểm thử **3 mô hình ML** (`RandomForest`, `HistGradientBoosting`, `SVM-RBF`) và **3 mô hình DL PyTorch** (`CryptoMLP`, `Crypto1DCNN`, `CryptoBiLSTM`), đạt **99.85% – 100.00%** Test Accuracy.
  - **Track B (`track_b_pentest/`)**: Ứng dụng các mô hình Track A vào **Pentest 14 hệ thống đa ngữ cảnh** vượt ra khỏi phạm vi chỉ TLS (API Gateway JWE, PostgreSQL TDE, Mobile Payment Vault, Cloud S3 Envelope, Web Session Cookie, Hospital EHR DB, Inter-Bank FIX Queue, Web SSO Token, Custom VPN Daemon, Webhook Bus, IoT Smart Grid Firmware, DRM License Server, Enterprise Backup Archive, Web Role Cookie), gồm **4 kịch bản `PASS`** và **10 kịch bản `FAIL`**, đạt **14/14** độ chính xác `PASS/FAIL` và phân loại đúng lớp lỗi; hỗ trợ thêm **Phòng Lab Pentest Tùy Chỉnh (What-If Simulator)**.
  - **Track C (`track_c_llm_advisor/` & `.env`)**: Đọc API Key Google AI Studio từ tệp `project_code/.env` (mặc định dùng mô hình nhẹ và tiết kiệm `gemini-3.1-flash-lite`) kết hợp **Built-in NIST/OWASP/CWE Cryptographic Expert Engine** để xác nhận an toàn khi `PASS`, hoặc giải thích nguyên nhân toán học, chỉ số vi phạm và khuyến nghị sửa chữa (*Before vs. After Code Patch*) khi `FAIL`.
  - **Giao diện & Điều khiển**: Hỗ trợ giao diện web **Streamlit Dashboard** (`streamlit run project_code/app.py`) và **CLI** (`python project_code/cli.py all`).
  - Xem tài liệu kỹ thuật & kết quả thực nghiệm chi tiết tại [`project_code/README.md`](project_code/README.md).

- **[`weeky_task/`](weeky_task/)**: Mã nguồn các bài tập thực hành từ Tuần 2 đến Tuần 10 (Mật mã cổ điển, RC4/Chaotic Stream, AES/Finite Field, RSA/ElGamal/FFDHE/ECC Cryptanalysis, SHA/HMAC, PQC Signatures).
- **[`weekly_report/`](weekly_report/)**: Các báo cáo tiến độ và bài nộp theo từng tuần.

---

## 🚀 Hướng Dẫn Cài Đặt & Chạy Đồ Án Chính (`project_code`)

```powershell
# 1. Cài đặt thư viện phụ thuộc
pip install -r project_code/requirements.txt

# 2. (Tùy chọn) Mở project_code/.env và dán Google AI Studio API Key cho Track C
# GEMINI_API_KEY=...
# GEMINI_MODEL=gemini-3.1-flash-lite

# 3. Chạy toàn bộ pipeline End-to-End (Track A -> Track B 14 hệ thống -> Track C)
python project_code/cli.py all

# 4. Khởi chạy giao diện Web Streamlit
streamlit run project_code/app.py
# Hoặc:
python project_code/cli.py gui
```

---

## ⚖️ Giấy Phép (License)

Dự án được phân phối dưới giấy phép trong tệp [`LICENSE`](LICENSE).
