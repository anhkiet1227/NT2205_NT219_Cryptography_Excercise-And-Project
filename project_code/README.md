# NT2205 / NT219 — Hệ Thống Phát Hiện Lỗ Hổng AES & Pentest Đa Ngữ Cảnh Tích Hợp ML/DL + LLM Advisor

<div align="center">

### ĐỒ ÁN MÔN HỌC MẬT MÃ HỌC (CRYPTOGRAPHY EXERCISE AND PROJECT)

## PHÂN TÍCH 10 LỖ HỔNG AES PHỔ BIẾN BẰNG HỌC MÁY / HỌC SÂU, ỨNG DỤNG PENTEST HỆ THỐNG ĐA NGỮ CẢNH & TƯ VẤN VÁ LỖI QUA GEMINI LLM

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python)](https://www.python.org/)
[![PyTorch](https://img.shields.io/badge/PyTorch-Deep%20Learning-EE4C2C.svg?logo=pytorch)](https://pytorch.org/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-ML-F7931E.svg?logo=scikit-learn)](https://scikit-learn.org/)
[![Streamlit App](https://img.shields.io/badge/Streamlit-Web%20Dashboard-FF4B4B.svg?logo=streamlit)](https://streamlit.io/)
[![Google AI Studio](https://img.shields.io/badge/Google%20AI%20Studio-Gemini%20Flash%20Lite-4285F4.svg?logo=google)](https://aistudio.google.com/)
[![UIT - VNU-HCM](https://img.shields.io/badge/University-UIT--VNU--HCM-orange.svg)](https://www.uit.edu.vn/)

</div>

---

- **Môn học:** Mật mã học (`NT2205` / `NT219`)
- **Học viên thực hiện:** Võ Anh Kiệt (MSHV: `26848109`)
- **Đơn vị đào tạo:** Trường Đại học Công nghệ Thông tin — ĐHQG TP.HCM (`UIT - VNUHCM`)
- **Kiến trúc hệ thống:** **3-Track End-to-End Platform** (`Track A` ML/DL $\rightarrow$ `Track B` Multi-Context System Pentest $\rightarrow$ `Track C` Lightweight LLM Security Advisor)

---

## 📌 Tổng Quan Kiến Trúc 3-Track

Hệ thống thoát khỏi giới hạn chỉ kiểm thử riêng giao thức TLS, mở rộng thành nền tảng **phân tích mật mã AES và kiểm thử xâm nhập (Pentest) đa ngữ cảnh** trên 3 Track liên hoàn:

1. **Track A (`track_a_ml_dl/`) — Xây Dựng Dataset 10 Lỗ Hổng AES Phổ Biến Nhất & Huấn Luyện/Kiểm Thử 6 Mô Hình ML/DL:**
   - Tự động tải và tích hợp **5 bộ vector kiểm thử chuẩn quốc tế Google / C2SP Wycheproof** (`1,635` vectors từ `aes_gcm_test.json`, `aes_cbc_pkcs5_test.json`, `aes_eax_test.json`, `aes_ccm_test.json`, `aes_cmac_test.json`).
   - Kết hợp thực thi mật mã AES thực tế (`cryptography`) trên dữ liệu đa ngữ cảnh (API JSON token, bản ghi CSDL EHR, HTTP Cookie, Cloud Object S3, gói tin tài chính FIX, khung truyền IoT) để xây dựng **4,400 mẫu** (`400` mẫu/lớp) thuộc **11 lớp** (**1 lớp chuẩn an toàn `PASS` + 10 lỗ hổng AES phổ biến nhất `FAIL`**).
   - Trích xuất **22 đặc trưng mật mã & kênh kề** cùng **chuỗi tín hiệu 64-step 1D trace** để huấn luyện và đánh giá **3 mô hình Học máy** (`ML_RandomForest`, `ML_HistGradientBoosting`, `ML_SVM_RBF`) và **3 mô hình Học sâu PyTorch** (`DL_CryptoMLP`, `DL_Crypto1DCNN`, `DL_CryptoBiLSTM`).

2. **Track B (`track_b_pentest/`) — Ứng Dụng Model Vào Pentest 14 Hệ Thống Đa Ngữ Cảnh (`PASS` & `FAIL`):**
   - Triển khai dịch vụ mục tiêu `AESSystemPentestServer` qua TCP Socket (`127.0.0.1`) mô phỏng **14 hệ thống doanh nghiệp thực tế** ngoài phạm vi chỉ TLS: **4 hệ thống đạt chuẩn an toàn (`Target 00..03 -> PASS`)** và **10 hệ thống chứa lỗ hổng (`Target 04..13 -> FAIL`)**.
   - `AESSystemPentestAuditor` kết nối trực tiếp tới mục tiêu, thực hiện **9 hạng mục kiểm thử chủ động (`PT-01..PT-09`)**, trích xuất telemetry và gọi đồng thời cả **6 mô hình ML/DL của Track A** để kết luận `PASS` hay `FAIL` kèm độ tự tin từng model.
   - Tích hợp **Phòng Lab Pentest Tùy Chỉnh (Interactive What-If Simulator)** ngay trên giao diện Streamlit để người dùng thay đổi chế độ AES, chính sách IV/Nonce, độ dài Tag, mức độ Padding Oracle/Timing Leak, KDF và quan sát kết quả `PASS`/`FAIL` tức thời.

3. **Track C (`track_c_llm_advisor/` & `.env`) — LLM Security Advisor Nhẹ Qua Google AI Studio:**
   - Tự động nạp cấu hình từ tệp `project_code/.env` (`GEMINI_API_KEY` và mặc định mô hình nhẹ, chi phí thấp `GEMINI_MODEL=gemini-3.1-flash-lite`; hỗ trợ `gemini-flash-lite-latest`, `gemini-flash-latest`, `gemini-2.5-flash`).
   - Phân tích kết quả Pentest từ Track B theo hai nhánh rõ ràng:
     - **Nếu `PASS`:** Xác nhận các chỉ số mật mã đạt chuẩn an toàn và đề xuất quy trình duy trì bảo mật (*Defense-in-Depth*: Key Rotation, AAD Context Binding, CI/CD Drift Check).
     - **Nếu `FAIL`:** Giải thích nguyên nhân toán học, chỉ rõ hạng mục và chỉ số telemetry vi phạm ngưỡng, đánh giá mức độ nghiêm trọng (CWE, CVSS v3.1, NIST SP 800-38A/D/132, OWASP A04:2025 (A02:2021 cũ)) và xuất mã nguồn vá lỗi (*Before vs. After Remediation Patch*).
   - Tích hợp sẵn **Built-in NIST/OWASP/CWE Cryptographic Expert Engine** cho toàn bộ 11 lớp để hệ thống vận hành trơn tru ngay cả khi chưa nhập API Key hoặc chạy offline.

---

## 🗂️ Cấu Trúc Thư Mục (`project_code/`)

```text
project_code/
├── app.py                                      # Giao diện Web Dashboard tương tác (Streamlit 4 Tabs)
├── cli.py                                      # Giao diện dòng lệnh hợp nhất (build-data, train, audit, advise, all, gui)
├── .env                                        # Cấu hình API key Google AI Studio (GEMINI_API_KEY, GEMINI_MODEL)
├── .env.example                                # Tệp mẫu cấu hình môi trường .env
├── requirements.txt                            # Danh sách thư viện Python phụ thuộc
├── README.md                                   # Tài liệu chi tiết kiến trúc và kết quả đồ án
├── track_a_ml_dl/
│   ├── __init__.py
│   ├── dataset_builder.py                      # Tải Google Wycheproof, trích xuất 22 đặc trưng + 64-step trace (11 lớp)
│   ├── models_dl.py                            # 3 kiến trúc PyTorch: CryptoMLP, Crypto1DCNN, CryptoBiLSTM
│   └── trainer_evaluator.py                    # Train/Test 6 mô hình, xuất 5 biểu đồ & TrackAInferenceEngine
├── track_b_pentest/
│   ├── __init__.py
│   └── pentest_aes_server_and_auditor.py       # 14 mục tiêu Pentest (4 PASS + 10 FAIL), TCP Probes & What-If Simulator
├── track_c_llm_advisor/
│   ├── __init__.py
│   └── llm_security_advisor.py                 # Đọc .env, gọi Gemini Flash Lite & Built-in NIST/OWASP/CWE Expert Engine
├── data/
│   ├── raw/                                    # 5 tệp Google/C2SP Wycheproof JSON (1,635 test vectors)
│   └── processed/                              # aes_vulnerability_dataset.csv, aes_dataset_tensors.npz, metadata & catalog JSON
└── outputs/
    ├── saved_models/                           # Từng file ML (*.joblib), DL (*.pt), feature_scaler.joblib, bundle & evaluation_summary.json
    ├── charts/                                 # 5 biểu đồ đánh giá Track A + 2 biểu đồ ma trận Pentest Track B
    └── reports/                                # 14 báo cáo Pentest JSON, all_profiles_audit_summary.json & Track C advisory .md
```

---

## 🔍 Danh Mục 11 Lớp Trong Track A (1 Chuẩn An Toàn `PASS` + 10 Lỗ Hổng AES Phổ Biến Nhất `FAIL`)

| Class | Mã Lớp | Trạng Thái | Chuẩn Tham Chiếu / CVSS | Bản Chất Toán Học & Dấu Hiệu Telemetry Chính |
| :---: | :--- | :---: | :--- | :--- |
| **0** | `SECURE_AES_GCM_BASELINE` | **PASS** | NIST SP 800-38D (SAFE) | $E_K$ dùng AES-256-GCM với Nonce CSPRNG 96-bit duy nhất, Tag 128-bit, thực thi Constant-Time ($\|t\| \le 4.5$), KDF mạnh. |
| **1** | `VULN_01_AES_ECB_PATTERN_LEAK` | **FAIL** | CWE-327 (CVSS 7.5) | $C_i = E_K(P_i)$ không có IV; khối bản rõ giống nhau cho khối mã trùng nhau (`ecb_block_collision_rate > 0.15`). |
| **2** | `VULN_02_CBC_STATIC_ZERO_IV` | **FAIL** | CWE-329 / CWE-1204 (7.4) | $C_1 = E_K(P_1 \oplus IV_{\text{const}})$ với $IV$ cố định hoặc toàn `0x00`; lộ tiền tố dữ liệu (`iv_uniqueness_ratio <= 0.15`). |
| **3** | `VULN_03_CBC_PREDICTABLE_SEQ_IV` | **FAIL** | CWE-329 / BEAST (7.4) | $IV_{k+1} = IV_k + \Delta$ dự đoán được (`iv_sequential_autocorr > 0.80`, `iv_hamming_dist_mean < 0.18`). |
| **4** | `VULN_04_CBC_PKCS7_PADDING_ORACLE` | **FAIL** | CWE-209 / POODLE (8.6) | Trả lỗi khác biệt khi hậu tố PKCS#7 sai, làm lộ $D_K(C_i)$ từng byte (`padding_oracle_error_leak_rate > 0.70`). |
| **5** | `VULN_05_CBC_TIMING_SIDE_CHANNEL` | **FAIL** | CWE-385 / Lucky13 (7.4) | Thoát sớm trước khi tính HMAC tạo độ trễ phân biệt (`tvla_welch_t_stat > 4.5`, `padding_error_timing_delta_us > 12`). |
| **6** | `VULN_06_GCM_NONCE_REUSE_FORBIDDEN` | **FAIL** | CWE-323 / Forbidden (9.1) | Dùng lại Nonce gây lộ $P_1 \oplus P_2 = C_1 \oplus C_2$ và giải tìm khóa GHASH $H$ trên $GF(2^{128})$ để giả mạo bản tin. |
| **7** | `VULN_07_CTR_KEYSTREAM_REUSE` | **FAIL** | CWE-323 / KRACK (8.8) | Reset bộ đếm CTR về 0 dưới cùng khóa $K$, lặp lại luồng khóa $E_K(\text{Nonce} \parallel \text{Ctr})$ (`keystream_xor_leak_score > 0.65`). |
| **8** | `VULN_08_GCM_TRUNCATED_WEAK_TAG` | **FAIL** | CWE-347 (CVSS 8.2) | Cắt ngắn Authentication Tag còn 16–32 bit cho phép giả mạo với xác suất $2^{-t}$ (`auth_tag_bit_length_norm < 0.50`). |
| **9** | `VULN_09_WEAK_KDF_HARDCODED_KEY` | **FAIL** | CWE-326 / CWE-916 (8.1) | Dẫn xuất khóa bằng `MD5(pwd)` hoặc zero-pad không Salt/PBKDF2 (`key_derivation_entropy_score < 0.35`). |
| **10** | `VULN_10_CBC_UNAUTHENTICATED_BITFLIP` | **FAIL** | CWE-353 / CWE-345 (8.0) | Thiếu HMAC/AEAD; sửa $C_{i-1}' = C_{i-1} \oplus \Delta$ biến đổi bản rõ $P_i' = P_i \oplus \Delta$ (`ciphertext_malleability_score > 0.75`). |

---

## 📊 Kết Quả Thực Nghiệm Đã Kiểm Chứng

### 1. Track A — Kết Quả Đánh Giá 6 Mô Hình ML/DL Trên Tập Test (`4,400` mẫu, chia 70% Train / 15% Val / 15% Test)

Nguồn vector tích hợp từ **Google / C2SP Wycheproof**: **1,635 vectors** (`928` valid, `707` invalid). Kết quả trên **660 mẫu Test (11 lớp)**:

| Mô Hình | Nhóm | Test Accuracy | Macro Precision | Macro Recall | Macro F1-Score | ROC-AUC | Thời Gian Train |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`ML_RandomForest`** | Machine Learning | **100.00%** | 100.00% | 100.00% | **100.00%** | 1.0000 | `0.447s` |
| **`ML_HistGradientBoosting`** | Machine Learning | **99.85%** | 99.85% | 99.85% | **99.85%** | 1.0000 | `1.696s` |
| **`ML_SVM_RBF`** | Machine Learning | **100.00%** | 100.00% | 100.00% | **100.00%** | 1.0000 | `0.273s` |
| **`DL_CryptoMLP`** | Deep Learning (PyTorch) | **100.00%** | 100.00% | 100.00% | **100.00%** | 1.0000 | `3.943s` |
| **`DL_Crypto1DCNN`** | Deep Learning (PyTorch) | **100.00%** | 100.00% | 100.00% | **100.00%** | 1.0000 | `8.954s` |
| **`DL_CryptoBiLSTM`** | Deep Learning (PyTorch) | **100.00%** | 100.00% | 100.00% | **100.00%** | 1.0000 | `16.944s` |

### 2. Track B — Kết Quả Pentest Trên 14 Hệ Thống Đa Ngữ Cảnh (`4 PASS + 10 FAIL`)

Độ chính xác phân định **`PASS` / `FAIL`: `14 / 14` (`100.0%`)** | Độ chính xác phân loại đúng **11 lớp: `14 / 14` (`100.0%`)**:

| ID | Hệ Thống Mục Tiêu | Lĩnh Vực (Domain) | Kỳ Vọng | Pentest AI | Lớp Dự Đoán Đồng Thuận | Confidence | Checks PASS |
| :---: | :--- | :--- | :---: | :---: | :--- | :---: | :---: |
| `T00` | Microservice API Gateway & JWE Token Service | Cloud API / Identity Gateway | `PASS` | **`PASS`** | `SECURE_AES_GCM_BASELINE` | `98.51%` | `9/9` |
| `T01` | PostgreSQL Patient / Financial Field-Level Encryption | Database Column Encryption (TDE) | `PASS` | **`PASS`** | `SECURE_AES_GCM_BASELINE` | `97.01%` | `9/9` |
| `T02` | Mobile Banking Payment Vault & Local Keystore | FinTech Mobile App Storage | `PASS` | **`PASS`** | `SECURE_AES_GCM_BASELINE` | `97.85%` | `9/9` |
| `T03` | Cloud Object Storage (S3/MinIO) Envelope Service | Cloud Storage & Artifact Vault | `PASS` | **`PASS`** | `SECURE_AES_GCM_BASELINE` | `97.71%` | `9/9` |
| `T04` | E-Commerce Session Cookie & User Profile Encryptor | Web Application Session Management | `FAIL` | **`FAIL`** | `VULN_01_AES_ECB_PATTERN_LEAK` | `97.13%` | `2/9` |
| `T05` | Hospital EHR / HR Payroll Database Column Encryptor | Healthcare / Enterprise Database | `FAIL` | **`FAIL`** | `VULN_02_CBC_STATIC_ZERO_IV` | `96.85%` | `3/9` |
| `T06` | Inter-Bank Financial Messaging Queue (FIX Bus) | Financial Message Queue | `FAIL` | **`FAIL`** | `VULN_03_CBC_PREDICTABLE_SEQ_IV` | `99.08%` | `7/9` |
| `T07` | Web SSO Remember-Me Token Decryptor | Web Authentication / SSO | `FAIL` | **`FAIL`** | `VULN_04_CBC_PKCS7_PADDING_ORACLE` | `98.71%` | `6/9` |
| `T08` | Enterprise Custom VPN / Encrypted Tunnel Daemon | Network VPN / Tunnel Service | `FAIL` | **`FAIL`** | `VULN_05_CBC_TIMING_SIDE_CHANNEL` | `97.53%` | `7/9` |
| `T09` | High-Throughput Webhook & Event Bus Encryptor | Event-Driven Microservices | `FAIL` | **`FAIL`** | `VULN_06_GCM_NONCE_REUSE_FORBIDDEN` | `97.72%` | `5/9` |
| `T10` | IoT Smart Grid / Sensor Telemetry Firmware | Embedded / IoT Telemetry | `FAIL` | **`FAIL`** | `VULN_07_CTR_KEYSTREAM_REUSE` | `96.75%` | `2/9` |
| `T11` | Software License & DRM Verification Server | SaaS Licensing & DRM | `FAIL` | **`FAIL`** | `VULN_08_GCM_TRUNCATED_WEAK_TAG` | `98.90%` | `8/9` |
| `T12` | Enterprise File Backup & Archive Utility | Desktop / Server File Encryption | `FAIL` | **`FAIL`** | `VULN_09_WEAK_KDF_HARDCODED_KEY` | `97.00%` | `8/9` |
| `T13` | Web Privilege & Role Cookie Manager | Web Authorization Token | `FAIL` | **`FAIL`** | `VULN_10_CBC_UNAUTHENTICATED_BITFLIP` | `98.10%` | `7/9` |

---

## ⚙️ Cài Đặt, Cấu Hình `.env` & Khởi Chạy

### 1. Cài đặt thư viện
```powershell
pip install -r project_code/requirements.txt
```

### 2. Cấu hình API Key Google AI Studio (`.env`) cho Track C
Mở tệp [`project_code/.env`](file:///c:/Users/ACER/Desktop/NT2205_NT219_Cryptography_Excercise-And-Project/project_code/.env) (hoặc nhập trực tiếp ngay trên thanh Sidebar của giao diện Streamlit) và điền key lấy từ Google AI Studio (`https://aistudio.google.com/apikey`):

```env
GEMINI_API_KEY=your_google_ai_studio_api_key_here
GEMINI_MODEL=gemini-3.1-flash-lite
```

> Lưu ý: Nếu để trống `GEMINI_API_KEY`, Track C tự động chuyển sang **Built-in NIST/OWASP/CWE Cryptographic Expert Engine** mà không làm gián đoạn quá trình mô phỏng.

### 3. Khởi chạy Giao Diện Web Streamlit (`app.py`)
```powershell
streamlit run project_code/app.py
# Hoặc thông qua CLI:
python project_code/cli.py gui
```
Ứng dụng Streamlit gồm 4 Tab tương tác trực quan:
- **Tab 1 — `🗂️ Track A: Dataset & 10 Lỗ Hổng AES`:** Khám phá danh mục 10 lỗ hổng AES + Baseline PASS, thống kê 5 tệp Wycheproof, trực quan hóa Plotly 22 đặc trưng và tái tạo dataset.
- **Tab 2 — `🧠 Track A: Train & Test 6 Model ML/DL`:** Huấn luyện lại 6 mô hình, đối sánh Accuracy/Macro-F1/ROC-AUC, xem Precision/Recall/F1 từng lỗ hổng và 5 biểu đồ chẩn đoán.
- **Tab 3 — `🛡️ Track B: Pentest Hệ Thống (PASS & FAIL)`:** Chạy Live Pentest từng mục tiêu hoặc Batch Pentest cả 14 hệ thống thực tế, đồng thời thử nghiệm **Phòng Lab Pentest Tùy Chỉnh (What-If Simulator)**.
- **Tab 4 — `🤖 Track C: LLM Security Advisor (.env)`:** Phân tích kết quả `PASS`/`FAIL`, giải thích toán học và xuất khuyến nghị + mã nguồn vá lỗi chuẩn NIST/OWASP/CWE (hỗ trợ tải báo cáo `.md`).

### 4. Chạy Pipeline Bằng Dòng Lệnh (`cli.py`)
```powershell
# Chạy trọn vẹn End-to-End (Track A -> Track B 14 hệ thống -> Track C)
python project_code/cli.py all

# Hoặc chạy từng giai đoạn độc lập:
python project_code/cli.py build-data --samples-per-class 400
python project_code/cli.py train --epochs 24
python project_code/cli.py audit --profile all
python project_code/cli.py advise --provider auto
```
