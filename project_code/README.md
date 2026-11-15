# Hệ Thống Phân Tích & Pentest Lỗ Hổng Triển Khai AES Bằng ML/DL & LLM Advisor (3 Track)

Dự án môn học **NT2205 / NT219 — Cryptography Exercise and Project**, được thiết kế theo kiến trúc 3 Track kết hợp giao diện Web **Streamlit (`app.py`)**:

1. **Track A (`track_a_ml_dl/`) — Xây Dựng Dataset 10 Lỗ Hổng AES Phổ Biến Nhất & Train/Test 6 Mô Hình ML/DL**:
   - Tải và tích hợp 5 bộ vector kiểm thử chuẩn quốc tế **Google / C2SP Wycheproof** (`aes_gcm_test.json`, `aes_cbc_pkcs5_test.json`, `aes_eax_test.json`, `aes_ccm_test.json`, `aes_cmac_test.json`) kết hợp thực thi mật mã AES đa ngữ cảnh trên **11 lớp** (**1 lớp chuẩn an toàn `PASS` + 10 loại lỗ hổng AES phổ biến nhất `FAIL`**):
     - `Class 0 [PASS]`: `SECURE_AES_GCM_BASELINE` (AES-256-GCM chuẩn NIST SP 800-38D)
     - `Class 1 [FAIL]`: `VULN_01_AES_ECB_PATTERN_LEAK` (CWE-327 — Lộ mẫu khối 16-byte)
     - `Class 2 [FAIL]`: `VULN_02_CBC_STATIC_ZERO_IV` (CWE-329 / CWE-1204 — Static/Zero IV)
     - `Class 3 [FAIL]`: `VULN_03_CBC_PREDICTABLE_SEQ_IV` (CWE-329 / BEAST — IV tuần tự dự đoán được)
     - `Class 4 [FAIL]`: `VULN_04_CBC_PKCS7_PADDING_ORACLE` (CWE-209 / POODLE — Padding Oracle)
     - `Class 5 [FAIL]`: `VULN_05_CBC_TIMING_SIDE_CHANNEL` (CWE-385 / Lucky13 — Rò rỉ kênh kề thời gian TVLA)
     - `Class 6 [FAIL]`: `VULN_06_GCM_NONCE_REUSE_FORBIDDEN` (CWE-323 — Tái sử dụng Nonce AES-GCM)
     - `Class 7 [FAIL]`: `VULN_07_CTR_KEYSTREAM_REUSE` (CWE-323 — Reset Counter / Lặp Keystream AES-CTR)
     - `Class 8 [FAIL]`: `VULN_08_GCM_TRUNCATED_WEAK_TAG` (CWE-347 — Cắt ngắn Authentication Tag 16–32 bit)
     - `Class 9 [FAIL]`: `VULN_09_WEAK_KDF_HARDCODED_KEY` (CWE-326 / CWE-916 — Khóa yếu / thiếu KDF Salt)
     - `Class 10 [FAIL]`: `VULN_10_CBC_UNAUTHENTICATED_BITFLIP` (CWE-353 — Thiếu xác thực MAC, bị tấn công Bit-Flipping)
   - Huấn luyện và kiểm thử **3 mô hình ML** (`RandomForest`, `HistGradientBoosting`, `SVM-RBF`) và **3 mô hình DL PyTorch** (`CryptoMLP`, `Crypto1DCNN`, `CryptoBiLSTM`).

2. **Track B (`track_b_tls_deployment/`) — Ứng Dụng Model Vào Pentest Hệ Thống Đa Ngữ Cảnh (PASS & FAIL)**:
   - Mô phỏng **14 hệ thống thực tế** vượt ra khỏi ngữ cảnh chỉ TLS (API Gateway JWE, PostgreSQL TDE, Mobile Banking Keystore, Cloud S3 Envelope, Web Session Cookie, Hospital EHR DB, Financial Bus, Web SSO, Custom VPN, Webhook Bus, IoT Firmware, DRM License Server, Backup Archive, Web Role Cookie):
     - **4 mục tiêu chuẩn an toàn (`Target 00..03 -> PASS`)**
     - **10 mục tiêu chứa lỗ hổng (`Target 04..13 -> FAIL`)**
   - Thực hiện 9 hạng mục kiểm thử Pentest chủ động qua Socket TCP cục bộ (`PT-01..PT-09`) kết hợp cả **Phòng Lab Pentest Tùy Chỉnh (What-If Simulator)** và xuất ma trận đánh giá `PASS/FAIL`.

3. **Track C (`track_c_llm_advisor/` & `.env`) — LLM Security Advisor Nhẹ Qua Google AI Studio**:
   - Đọc cấu hình từ tệp `project_code/.env` (`GEMINI_API_KEY`, mặc định model nhẹ & tiết kiệm `GEMINI_MODEL=gemini-2.0-flash-lite`).
   - Nếu kết quả Pentest là **PASS**: Xác nhận an toàn các chỉ số và đề xuất biện pháp duy trì bảo mật (Defense-in-Depth).
   - Nếu kết quả Pentest là **FAIL**: Giải thích nguyên nhân toán học, chỉ số vi phạm và sinh khuyến nghị sửa chữa + mã nguồn vá lỗi (*Before vs. After*).
   - Tích hợp sẵn **Built-in NIST/OWASP/CWE Cryptographic Expert Engine** hoạt động mượt mà ngay cả khi chưa nhập API Key hoặc offline.

---

## Cấu Hình API Key Google AI Studio (`.env`)

Mở tệp `project_code/.env` (hoặc nhập trực tiếp ở thanh bên trong giao diện Streamlit) và dán API Key từ Google AI Studio:

```env
GEMINI_API_KEY=your_google_ai_studio_api_key_here
GEMINI_MODEL=gemini-2.0-flash-lite
```

## Hướng Dẫn Chạy Giao Diện Web Streamlit

```powershell
streamlit run project_code/app.py
# Hoặc thông qua CLI:
python project_code/cli.py gui
```

## Hướng Dẫn Chạy Toàn Bộ Pipeline Bằng CLI

```powershell
# Chạy End-to-End (Track A -> Track B 14 hệ thống -> Track C)
python project_code/cli.py all

# Hoặc chạy từng bước:
python project_code/cli.py build-data --samples-per-class 400
python project_code/cli.py train --epochs 24
python project_code/cli.py audit --profile all
python project_code/cli.py advise --provider auto
```
