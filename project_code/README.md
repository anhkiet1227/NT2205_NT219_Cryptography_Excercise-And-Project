# Hệ Thống Phát Hiện Lỗ Hổng Triển Khai AES & TLS Bằng ML/DL (Track A & B) Kết Hợp LLM Advisor (Track C)

Dự án môn học **NT2205 / NT219 — Cryptography Exercise and Project**, được thiết kế theo cấu trúc 3 Track:

1. **Track A (`track_a_ml_dl/`) — Core Machine Learning & Deep Learning**:
   - Tích hợp bộ dữ liệu chuẩn quốc tế **Google Wycheproof Test Vectors** (`aes_gcm_test.json`, `aes_cbc_pkcs5_test.json`) kết hợp với dữ liệu thực nghiệm mật mã và kênh kề thời gian (**3,000 mẫu** chia đều cho 5 lớp).
   - Trích xuất **18 đặc trưng thống kê & kênh kề mật mã** (Shannon Entropy, $\chi^2$ Uniformity, ECB 16-byte Block Collision Rate, IV Uniqueness, IV Sequential Autocorrelation, IV Hamming Distance, Welch's t-test TVLA Timing Leakage, Padding Timing Delta...) cùng **chuỗi tín hiệu 64 bước (1D Sequence Trace)**.
   - Huấn luyện và đối sánh **3 mô hình Học máy** (`RandomForest`, `HistGradientBoosting`, `SVM-RBF`) và **3 mô hình Học sâu PyTorch** (`CryptoMLP`, `Crypto1DCNN`, `CryptoBiLSTM`).
   - Tự động xuất **5 biểu đồ đánh giá chất lượng cao** tại `outputs/charts/`.

2. **Track B (`track_b_tls_deployment/`) — Triển Khai Local TLS/AES Server & Kiểm Định Lỗ Hổng Thực Tế**:
   - Triển khai `LocalCryptoTLSServer` chạy qua giao thức TCP Socket cục bộ (`127.0.0.1`) hỗ trợ 5 kịch bản cấu hình:
     - `Profile 0`: `SECURE_TLS13_AES_GCM` (An toàn chuẩn RFC 8446 / NIST SP 800-38D)
     - `Profile 1`: `VULN_AES_ECB_PATTERN_LEAK` (Lỗ hổng CWE-327 — Lộ mẫu khối 16-byte)
     - `Profile 2`: `VULN_CBC_STATIC_OR_PREDICTABLE_IV` (Lỗ hổng CWE-329 / BEAST — IV dự đoán được)
     - `Profile 3`: `VULN_CBC_PADDING_TIMING_ORACLE` (Lỗ hổng CWE-385 / Lucky13 CVE-2013-0169 — Rò rỉ thời gian kiểm tra Padding & MAC)
     - `Profile 4`: `VULN_GCM_NONCE_REUSE` (Lỗ hổng CWE-323 / Forbidden Attack — Tái sử dụng Nonce trong AES-GCM)
   - `TLSDeploymentAuditor` kết nối trực tiếp tới Server, thu thập bản mã, IV/Nonce và đo đạc thời gian phản hồi micro-second, sau đó gọi cả 6 mô hình ML/DL của Track A để phát hiện lỗ hổng và xuất biểu đồ chẩn đoán + báo cáo JSON.

3. **Track C (`track_c_llm_advisor/`) — LLM Phân Tích Nguyên Nhân & Khuyến Nghị Vá Lỗi**:
   - Đọc báo cáo `latest_audit_report.json` từ Track B, xây dựng Prompt chuẩn hóa theo **NIST SP 800-38A/D, NIST SP 800-52r2, RFC 8446, CWE**, và sinh báo cáo giải thích nguyên nhân toán học kèm mã nguồn vá lỗi (*Before vs. After Remediation Patch*).
   - Hỗ trợ gọi **Google Gemini API**, **OpenAI API**, **Local Ollama**, hoặc **Built-in NIST/RFC/CWE Cryptographic Expert Engine** (hoạt động ngay cả khi offline).

---

## Hướng Dẫn Chạy Bằng CLI

```powershell
# 1. Chạy toàn bộ quy trình End-to-End (Track A -> Track B -> Track C)
python project_code/cli.py all

# 2. Chỉ tải Google Wycheproof & Xây dựng Dataset (Track A)
python project_code/cli.py build-data --samples-per-class 600

# 3. Chỉ huấn luyện 6 mô hình ML/DL & Xuất 5 biểu đồ đánh giá (Track A)
python project_code/cli.py train --epochs 28

# 4. Triển khai Local TLS/AES Server & Kiểm định toàn bộ 5 kịch bản (Track B)
python project_code/cli.py audit --profile all

# 5. Chạy LLM Security Advisor để sinh khuyến nghị vá lỗi (Track C)
python project_code/cli.py advise --provider auto
```

## Hướng Dẫn Chạy Giao Diện Đồ Họa (PyQt6 GUI)

```powershell
python project_code/gui_pyqt6.py
# Hoặc:
python project_code/cli.py gui
```

