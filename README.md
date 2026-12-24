# NT2205_NT219 — Cryptography Exercise and Project

Kho lưu trữ bài tập thực hành hàng tuần và đồ án môn học **Mật mã học (`NT2205` / `NT219`)** — Trường Đại học Công nghệ Thông tin, ĐHQG TP.HCM (**UIT - VNUHCM**).

- **Giảng viên hướng dẫn:** TS. Nguyễn Ngọc Tự
- **Nhóm thực hiện:**
  - **Võ Anh Kiệt** (MSHV: `26848109`) — Track A ban đầu (dataset, 6 model ML/DL), Track C, giao diện Streamlit ban đầu.
  - **Trần Đặng Hồng Loan** (MSHV: `250202010`) — Track B (service hộp đen, bộ probe, luật bằng chứng, conformance), dataset CVE, dataset đo thật, phần đánh giá baseline/OOD và Track A phân tích mật mã S-AES.

> **Lưu ý về số liệu:** Để tránh lệch với lần chạy mới nhất, README này không ghi cứng các chỉ số kết quả thực nghiệm (accuracy, F1, số lượng CVE theo lần tải, kết quả S-AES…). Toàn bộ số liệu kèm đường dẫn file nguồn nằm tại [`project_code/docs/SLIDE_NUMBERS.md`](project_code/docs/SLIDE_NUMBERS.md) (sinh tự động bằng `python docs/make_slide_numbers.py`).

---

## Mục Lục

- [1. Tổng Quan Đồ Án Chính (`project_code/`)](#1-tổng-quan-đồ-án-chính-project_code)
- [2. Kiến Trúc & Các Thành Phần](#2-kiến-trúc--các-thành-phần)
- [3. Danh Mục 10 Lớp Lỗi AES & 1 Lớp An Toàn](#3-danh-mục-10-lớp-lỗi-aes--1-lớp-an-toàn)
- [4. Chi Tiết Từng Module](#4-chi-tiết-từng-module)
- [5. Giao Diện Web Streamlit (5 Tab)](#5-giao-diện-web-streamlit-5-tab)
- [6. Kết Quả Thực Nghiệm & Nguồn Dữ Liệu](#6-kết-quả-thực-nghiệm--nguồn-dữ-liệu)
- [7. Cài Đặt & Hướng Dẫn Chạy](#7-cài-đặt--hướng-dẫn-chạy)
- [8. Kiểm Thử (`pytest`)](#8-kiểm-thử-pytest)
- [9. Cấu Trúc Toàn Bộ Repository](#9-cấu-trúc-toàn-bộ-repository)
- [10. Giới Hạn & Ghi Chú Triển Khai](#10-giới-hạn--ghi-chú-triển-khai)
- [11. Giấy Phép & Ghi Nguồn](#11-giấy-phép--ghi-nguồn)

---

## 1. Tổng Quan Đồ Án Chính (`project_code/`)

Đồ án (Topic 02) tập trung vào **kiểm tra triển khai AES theo kiểu hộp đen** (black-box auditing):

```text
Sinh input  ──►  Gửi vào service qua API công khai (127.0.0.1)  ──►  Kiểm tra phản hồi
                                                                          │
                                                                          ▼
                       Kết luận PASS / CONDITIONAL / FAIL theo luật bằng chứng
                       ──►  Gắn CWE + CVE thật (OWASP A04:2025)
                       ──►  Track C giải thích & đề xuất bản vá (+ đối chiếu model tham khảo)
```

Bên cạnh đó, đồ án bổ sung **Track A (phân tích mật mã S-AES bằng neural network)** theo yêu cầu phân tích mật mã học có đối chứng, và giữ **bộ phân loại ML/DL (6 model)** trên dataset đo thật làm kênh tham khảo.

**Vì sao kết luận lấy từ luật bằng chứng thay vì model ML/DL?**
- Mỗi finding của Track B đều gắn request/response cụ thể, CWE và CVE đã đối chiếu trên NVD.
- Trên tập biến thể ngoài phân phối (OOD) chưa gặp khi huấn luyện, luật bằng chứng giữ độ chính xác ổn định hơn rõ rệt so với các model ML/DL (xem bảng đối chiếu trong [`project_code/docs/SLIDE_NUMBERS.md`](project_code/docs/SLIDE_NUMBERS.md)).
- Khi nhãn của model tham khảo mâu thuẫn với luật bằng chứng, báo cáo pentest gắn cờ `needs_human_review: true` và Track C cảnh báo rõ **cần người kiểm tra**.

---

## 2. Kiến Trúc & Các Thành Phần

| Thành phần | Đường dẫn | Vai trò chính |
|---|---|---|
| **Track A — Phân tích mật mã S-AES** | `project_code/track_a_cryptanalysis/` | Cài đặt S-AES 16-bit (kiểm chứng bằng ví dụ Musa et al. 2003) và thí nghiệm dự đoán bit khóa bằng neural network (1 vòng vs 2 vòng, split theo khóa vs `iid`, baseline tuyến tính/đa số, đối chứng nhãn xáo trộn, đường học và vét cạn 2^16 khóa). |
| **Track B — Service hộp đen** | `project_code/track_b_pentest/blackbox_service.py` | Service AES thật chạy trên `127.0.0.1` qua TCP socket (frame 4-byte big-endian + JSON: `hello`, `encrypt`, `decrypt`, `close`). Hỗ trợ 6 chế độ (`GCM`, `CBC_ETM`, `CBC_MTE`, `CBC_NOMAC`, `ECB`, `CTR`), 1 lớp an toàn + 10 lớp lỗi. Không lộ cấu hình hay nhãn cho auditor. |
| **Track B — Bộ probe & luật bằng chứng** | `project_code/track_b_pentest/probes.py` | 10 probe `P0–P9` đo phản hồi thật, trích xuất 22 đặc trưng + chuỗi 64 bước, áp dụng luật cố định để xuất findings và verdict `PASS` / `CONDITIONAL` / `FAIL`. |
| **Track B — Conformance** | `project_code/track_b_pentest/conformance.py` | Kiểm thử white-box lõi mã hóa AES bằng vector chuẩn **NIST CAVP `KAT_AES.zip`** (ECB/CBC) và **Project Wycheproof** (`aes_gcm_test.json`, `aes_cbc_pkcs5_test.json`). |
| **Track B — Pentest 14 target & probe matrix** | `project_code/track_b_pentest/pentest_aes_server_and_auditor.py`, `run_probe_matrix.py` | Chạy kiểm định tự động 14 hệ thống có tên (4 `PASS` + 10 `FAIL`) và đánh giá luật bằng chứng trên các biến thể service ngẫu nhiên (kể cả service 2 lỗi cùng lúc). |
| **Dataset CVE (OWASP A04:2025)** | `project_code/data/cve/` | Thu thập CVE từ NVD API 2.0 theo 32 CWE của **OWASP A04:2025 Cryptographic Failures** (A02:2021 cũ), cache thô gzip kèm SHA-256 manifest, và ánh xạ 10 lớp lỗi → CWE → CVE có link NVD. |
| **Bộ phân loại ML/DL (tham khảo)** | `project_code/track_a_ml_dl/` | Đo dataset thật từ các service hộp đen (`train`/`val`/`test`/`ood`/`multi`), huấn luyện 6 model (3 ML + 3 DL PyTorch), chạy baseline/ablation/nhãn xáo trộn/OOD. *(Tên thư mục giữ từ bản giữa kỳ.)* |
| **Track C — LLM Security Advisor** | `project_code/track_c_llm_advisor/` | Giải thích nguyên nhân PASS/FAIL, trình bày bằng chứng và đề xuất bản vá; **chỉ trích dẫn CVE có trong `aes_class_cve_mapping.json`**. Hỗ trợ Gemini (`.env`), OpenAI, Ollama và Built-in Expert Engine offline. |
| **Giao diện & CLI** | `project_code/app.py`, `project_code/cli.py` | Dashboard Streamlit 5 tab và CLI thống nhất cho toàn bộ pipeline. |

---

## 3. Danh Mục 10 Lớp Lỗi AES & 1 Lớp An Toàn

Ánh xạ đầy đủ từ lớp lỗi → CWE → CVE thật (kèm link NVD, CVSS và ghi chú khi CWE trên NVD khác CWE chính): [`project_code/data/cve/aes_class_cve_mapping.json`](project_code/data/cve/aes_class_cve_mapping.json).

| Lớp | Tên lớp | Finding ID | CWE chính | Mức độ | Target kiểm định (`pentest_aes_server_and_auditor.py`) |
|---:|---|---|---|---|---|
| 0 | `SECURE_AES_GCM_BASELINE` (AES-GCM chuẩn, an toàn) | — | — | — | `T00`–`T03` (`PASS_01_API_GATEWAY_JWE`, `PASS_02_POSTGRES_TDE_COLUMN`, `PASS_03_MOBILE_PAYMENT_VAULT`, `PASS_04_CLOUD_S3_ENVELOPE`) |
| 1 | `VULN_01_AES_ECB_PATTERN_LEAK` (ECB lộ mẫu khối) | `F-ECB` | CWE-327 | HIGH | `T04 FAIL_01_ECOMMERCE_COOKIE_ECB` |
| 2 | `VULN_02_CBC_STATIC_ZERO_IV` (CBC IV tĩnh / toàn 0) | `F-STATIC-IV` | CWE-329, CWE-1204 | HIGH | `T05 FAIL_02_HOSPITAL_DB_STATIC_IV` |
| 3 | `VULN_03_CBC_PREDICTABLE_SEQ_IV` (CBC IV tuần tự, đoán được) | `F-PREDICTABLE-IV` | CWE-329 | HIGH | `T06 FAIL_03_FINBUS_PREDICTABLE_IV` |
| 4 | `VULN_04_CBC_PKCS7_PADDING_ORACLE` (Padding oracle) | `F-PADDING-ORACLE` | CWE-209, CWE-203 | HIGH | `T07 FAIL_04_SSO_PADDING_ORACLE` |
| 5 | `VULN_05_CBC_TIMING_SIDE_CHANNEL` (Rò rỉ thời gian kiểu Lucky13) | `F-TIMING` | CWE-208, CWE-385 | MEDIUM | `T08 FAIL_05_VPN_TIMING_CHANNEL` |
| 6 | `VULN_06_GCM_NONCE_REUSE_FORBIDDEN` (Dùng lại nonce GCM) | `F-GCM-NONCE-REUSE` | CWE-323 | CRITICAL | `T09 FAIL_06_WEBHOOK_GCM_NONCE_REUSE` |
| 7 | `VULN_07_CTR_KEYSTREAM_REUSE` (Dùng lại keystream CTR) | `F-CTR-KEYSTREAM-REUSE` | CWE-323 | HIGH | `T10 FAIL_07_IOT_CTR_KEYSTREAM_REUSE` |
| 8 | `VULN_08_GCM_TRUNCATED_WEAK_TAG` (Tag GCM ngắn / bị cắt) | `F-WEAK-TAG` | CWE-347, CWE-354 | HIGH | `T11 FAIL_08_LICENSE_GCM_SHORT_TAG` |
| 9 | `VULN_09_WEAK_KDF_HARDCODED_KEY` (Dẫn xuất khóa yếu từ mật khẩu) | `F-WEAK-KEY` | CWE-916, CWE-321, CWE-326 | CRITICAL | `T12 FAIL_09_BACKUP_WEAK_KDF_KEY` |
| 10 | `VULN_10_CBC_UNAUTHENTICATED_BITFLIP` (CBC không xác thực) | `F-MALLEABLE` | CWE-353, CWE-345 | HIGH | `T13 FAIL_10_ROLE_COOKIE_BITFLIP` |

---

## 4. Chi Tiết Từng Module

### 4.1. Track A — Phân tích mật mã S-AES (`track_a_cryptanalysis/`)
- **`saes.py`**: Cài đặt S-AES (khối 16-bit, khóa 16-bit) theo bài báo *Musa, Schaefer, Wedig (Cryptologia 2003)*, cả bản scalar và bản vector hóa NumPy; hỗ trợ `rounds=2` (đầy đủ) và `rounds=1` (giảm vòng), được kiểm bằng ví dụ chuẩn của bài báo (`PT = 0x6F6B`, `K = 0xA73B` → `CT = 0x0738`).
- **`saes_experiment.py`**: Bài toán *known-plaintext* (đầu vào `P || C` 32 bit → dự đoán 16 bit khóa):
  - So sánh **MLP 3 lớp ẩn** (`32 → 512 → 512 → 256 → 16`, ReLU) với **Logistic (tuyến tính)**, **đoán bit đa số**, và **đối chứng nhãn xáo trộn**.
  - Hai chế độ chia dữ liệu: `key` (tách rời hoàn toàn khóa giữa train/val/test) và `iid`.
  - Vẽ đường học (learning curve theo kích thước train trên key-split) và đối chiếu **tấn công cổ điển vét cạn 2^16 khóa**.
  - Sinh dataset `.npz` tại `data/processed/saes/` và báo cáo tại `outputs/reports/saes_experiments.{json,md}`. Hỗ trợ cờ `--quick` và `--seeds`.
  - *Lưu ý:* S-AES là cipher đồ chơi để minh họa đánh giá thực nghiệm, không phải bằng chứng AES-128 bị phá.

### 4.2. Track B — Bộ probe hộp đen & Conformance (`track_b_pentest/`)
10 probe `P0–P9` chạy qua phiên TCP (`ProbeSession` trong `probes.py`, có ngân sách request và ghi log từng request/response kèm `rtt_us`):

| Probe | Tên | Nội dung kiểm tra |
|---|---|---|
| `P0` | `structure` | Đo kích thước `iv`, `ct`, `tag` theo độ dài bản rõ để suy ra block padding / AEAD tag. |
| `P1` | `ecb_pattern` | Gửi các khối bản rõ lặp lại, kiểm tra tỷ lệ lặp khối mã và tính tất định. |
| `P2` | `iv_nonce` | Thu thập nhiều token để kiểm tra tính duy nhất, byte 0, tính tuần tự và thống kê bản mã. |
| `P3` | `keystream_reuse` | Với nonce lặp lại và bản rõ tự chọn, xác minh `C1 ⊕ C2 == P1 ⊕ P2`. |
| `P4` | `tamper` | Lật 1 bit bản mã, kiểm tra service có chấp nhận và làm đổi bản rõ tương ứng không. |
| `P5` | `tag` | Thử sửa tag, cắt ngắn tag và giả mạo tag 1 byte khi service chấp nhận tag rất ngắn. |
| `P6` | `padding_oracle` | Thử 256 giá trị byte cuối, phân biệt nhóm lỗi phản hồi và thử khôi phục 1 byte bản rõ. |
| `P7` | `timing` | Phép kiểm TVLA / Welch t-test kiểu dudect giữa 2 lô request xen kẽ; ngưỡng cố định `4.5`. |
| `P8` | `weak_kdf` | Thử offline từ điển mật khẩu phổ biến với các KDF (`md5`, `sha256`, `sha256_16`, `sha1_16`, `zero_pad16`, `zero_pad32`). Từ điển chỉ phủ một phần danh sách mật khẩu của lab để phản ánh bỏ sót thực tế. |
| `P9` | `negative_tests` | Gửi các token dị dạng kiểu Wycheproof để kiểm tra fail-closed. |

- **Luật kết luận (`evidence_verdict`)**: `FAIL` nếu có ít nhất 1 finding; `CONDITIONAL` nếu không có finding nhưng audit chưa hoàn tất; `PASS` nếu mọi probe hoàn tất sạch. Khi nhiều finding cùng nổ, lớp chính được xếp theo `PRIMARY_ORDER = (9, 1, 6, 7, 2, 3, 8, 4, 5, 10)`.
- **Conformance (`conformance.py`)**: Chạy vector `NIST CAVP KAT_AES.zip` và `Wycheproof` (`AES-GCM`, `AES-CBC-PKCS5`) trực tiếp trên `CryptoCore` của service. Các biến thể lỗi như dùng lại nonce hay chấp nhận tag bị cắt vẫn có thể vượt qua conformance — cho thấy cần kết hợp probe hộp đen.

### 4.3. Bộ phân loại ML/DL tham khảo (`track_a_ml_dl/`)
- **`measured_dataset.py`**: Đo dataset trực tiếp từ các service hộp đen trên `127.0.0.1`, tách theo từng service thành 5 split: `train`, `val`, `test`, `ood` (các biến thể giữ riêng như GCM tag 96-bit, IV tĩnh khác 0, bước nhảy IV = 8, timing leak yếu hơn, nonce counter reset, CTR counter pool, nhận tag cắt ngắn, KDF `zero_pad16`, jitter 60 µs) và `multi` (service mang 2 lỗi cùng lúc). Lưu 57 log request/response mẫu (`.jsonl.gz`) trong `data/processed/measured/logs/`.
- **22 đặc trưng (`FEATURE_NAMES`) + chuỗi telemetry 64 bước**: gồm thống kê bản mã (`ciphertext_shannon_entropy`, `ciphertext_chi_square`, `ecb_block_collision_rate`), IV/nonce (`iv_entropy`, `iv_uniqueness_ratio`, `iv_sequential_autocorr`, `iv_hamming_dist_mean`, `iv_zero_byte_ratio`), timing (`timing_mean_us`, `timing_std_us`, `timing_skewness`, `timing_p95_p05_spread_us`, `tvla_welch_t_stat`, `padding_error_timing_delta_us`), oracle/tag/KDF/malleability (`padding_oracle_error_leak_rate`, `keystream_xor_leak_score`, `auth_tag_bit_length_norm`, `tag_forgery_acceptance_rate`, `key_derivation_entropy_score`, `ciphertext_malleability_score`, `aead_mode_flag`, `wycheproof_anomaly_score`).
- **6 mô hình (`trainer_evaluator.py`, `models_dl.py`)**:
  - ML (scikit-learn): `ML_RandomForest`, `ML_HistGradientBoosting`, `ML_SVM_RBF` (`CalibratedClassifierCV` + RBF SVC).
  - DL (PyTorch, `AdamW` + `CosineAnnealingLR`): `DL_CryptoMLP`, `DL_Crypto1DCNN` (hợp nhất Conv1D trên chuỗi 64 bước + 22 đặc trưng bảng), `DL_CryptoBiLSTM` (BiLSTM + Temporal Attention trên chuỗi 16×4 + 22 đặc trưng bảng).
  - Xuất trọng số vào `outputs/saved_models/` và 5 biểu đồ chẩn đoán vào `outputs/charts/` (Track B xuất thêm 2 biểu đồ `6_` và `7_`).
- **`baselines.py`**: So sánh với luật Track B, đoán lớp đông nhất, đối chứng nhãn xáo trộn, RF chỉ dùng đặc trưng ciphertext, ablation bỏ từng nhóm đặc trưng (`timing`, `error_oracle`, `iv_nonce`, `kdf`, `ciphertext_stats`) và độ dao động RF theo 5 seed. Xuất `outputs/reports/track_a_baselines.{json,md}`.
- *Dataset giả lập cũ (`--dataset synthetic`)* vẫn được giữ trong `data/processed/` để đối chiếu nhưng **không dùng cho kết quả** vì đặc trưng được gán theo nhãn lớp.

### 4.4. Track C — LLM Security Advisor (`track_c_llm_advisor/`)
- Tự động nạp cấu hình từ `project_code/.env` (xem mẫu tại [`project_code/.env.example`](project_code/.env.example); `.env` đã được đưa vào `.gitignore`).
- Hỗ trợ `--provider`: `auto`, `gemini`, `openai`, `ollama`, `expert_kb`.
  - Với Gemini (Google AI Studio), thử lần lượt model ưu tiên (mặc định `gemini-3.1-flash-lite`) rồi fallback qua `gemini-flash-lite-latest`, `gemini-flash-latest`, `gemini-2.5-flash`; nếu không có key hoặc API lỗi thì tự chuyển sang **Built-in NIST/OWASP/CWE Cryptographic Expert Engine** offline.
- Ràng buộc trích dẫn CVE từ [`project_code/data/cve/aes_class_cve_mapping.json`](project_code/data/cve/aes_class_cve_mapping.json) qua `track_b_pentest/cve_refs.py`, đồng thời ghi rõ khi model tham khảo và luật mâu thuẫn (`needs_human_review`).
- Xuất báo cáo tại `outputs/reports/latest_track_c_advisory.md`.

### 4.5. Dataset CVE theo OWASP A04:2025 (`data/cve/`)
- `fetch_nvd_cves.py`: Tải CVE từ NVD API 2.0 cho 32 CWE của OWASP A04:2025, kết hợp tìm kiếm từ khóa và tra cứu trực tiếp từng CVE trong catalog. Cache thô lưu tại `data/cve/raw/*.json.gz` kèm SHA-256 trong `manifest.json`; hỗ trợ `--offline` và biến môi trường `NVD_API_KEY`.
- `build_class_mapping.py`: Sinh `aes_class_cve_mapping.json` trực tiếp từ cache NVD.

---

## 5. Giao Diện Web Streamlit (5 Tab)

Khởi chạy bằng `streamlit run project_code/app.py` hoặc `python project_code/cli.py gui`:

1. **`🗂️ Dataset & 10 Lỗ Hổng AES`**: Xem dataset đo thật, catalog 10 lỗ hổng + CWE/CVE và nút đo lại dataset.
2. **`🧠 Bộ Phân Loại ML/DL (Tham Khảo)`**: Xem/huấn luyện lại 6 model ML/DL, so sánh Test/OOD/baseline và các biểu đồ chẩn đoán.
3. **`🔐 Track A: Phân Tích Mật Mã S-AES`**: Kiểm chứng vector chuẩn Musa et al. (2003), bảng kết quả MLP vs baseline (1/2 vòng, `key`/`iid`), biểu đồ learning curve và nút chạy thử brute-force 2^16 khóa.
4. **`🛡️ Track B: Pentest Hệ Thống (PASS & FAIL)`**: Gồm 2 sub-tab:
   - *Pentest 14 Target (Socket Testbed)*: Chạy audit trực tiếp trên service hộp đen và xem bằng chứng/finding/CVE.
   - *Phòng Lab Pentest Tùy Chỉnh (Interactive What-If)*: Thử nghiệm cấu hình giả định tương tác.
5. **`🤖 Track C: LLM Security Advisor (.env)`**: Chọn provider/model, sinh báo cáo giải thích và đề xuất bản vá kèm prompt đã gửi.

---

## 6. Kết Quả Thực Nghiệm & Nguồn Dữ Liệu

Tất cả số liệu mới nhất (tự động trích từ JSON kết quả, không sửa tay) đều nằm tại:

- **Tổng hợp số liệu slide & báo cáo:** [`project_code/docs/SLIDE_NUMBERS.md`](project_code/docs/SLIDE_NUMBERS.md) (sinh lại bằng `python docs/make_slide_numbers.py`).
- **Nguồn dữ liệu, commit ghim, SHA-256 & license:** [`project_code/docs/DATA_SOURCES.md`](project_code/docs/DATA_SOURCES.md).

Các báo cáo chi tiết tương ứng trong `project_code/`:

| Thí nghiệm | File báo cáo nguồn | Tóm tắt định tính |
|---|---|---|
| Dataset CVE (OWASP A04:2025) | [`data/cve/cve_stats.json`](project_code/data/cve/cve_stats.json), [`data/cve/aes_class_cve_mapping.json`](project_code/data/cve/aes_class_cve_mapping.json) | Thống kê toàn bộ CVE thuộc 32 CWE của A04:2025, tập con liên quan AES, phân bố CVSS và ánh xạ 10 lớp lỗi. |
| Kiểm tra conformance | [`outputs/reports/conformance_results.json`](project_code/outputs/reports/conformance_results.json) | Kiểm tra `KAT_AES` (ECB/CBC) và Wycheproof (GCM, CBC-PKCS5). Biến thể lỗi nonce reuse / tag bị cắt vẫn vượt vector chuẩn → cần probe hộp đen. |
| Probe matrix (luật bằng chứng) | [`outputs/reports/probe_matrix.md`](project_code/outputs/reports/probe_matrix.md) | Đánh giá bộ probe và luật trên biến thể ngẫu nhiên mỗi lớp + service 2 lỗi cùng lúc; lớp KDF yếu có bỏ sót chủ ý do từ điển chỉ phủ một phần. |
| Pentest 14 target có tên | [`outputs/reports/all_profiles_audit_summary.json`](project_code/outputs/reports/all_profiles_audit_summary.json) | Kết quả chi tiết `PASS`/`FAIL`, finding ID, model tham khảo và số request trên `T00–T13`. |
| Dataset đo thật & Bộ phân loại ML/DL | [`data/processed/measured/dataset_metadata.json`](project_code/data/processed/measured/dataset_metadata.json), [`outputs/reports/track_a_baselines.md`](project_code/outputs/reports/track_a_baselines.md) | So sánh 6 model với luật Track B, baseline, nhãn xáo trộn, RF chỉ ciphertext và ablation nhóm đặc trưng trên cả tập Test lẫn OOD. |
| Track A — S-AES | [`outputs/reports/saes_experiments.md`](project_code/outputs/reports/saes_experiments.md) | Bản 1 vòng cho MLP độ chính xác bit khóa vượt mức ngẫu nhiên 50% (tăng theo số mẫu train), còn bản 2 vòng đầy đủ và các baseline đều quanh 50%; vét cạn 2^16 khóa tìm đúng khóa với 2 cặp `(P, C)`. |

---

## 7. Cài Đặt & Hướng Dẫn Chạy

### 7.1. Cài đặt thư viện

```bash
pip install -r project_code/requirements.txt
cd project_code
```

> **Ghi chú môi trường:** Repo đã được kiểm tra trên Python 3.12, Intel macOS (với `torch 2.2.2` nên cần ghim `numpy<2`, `scipy<1.14`, `scikit-learn<1.6`, `pandas<2.3`, `pyarrow<18`). Trên Windows/Linux với `torch` mới, dùng trực tiếp `project_code/requirements.txt`.

*(Tùy chọn)* Cấu hình Track C online: sao chép [`project_code/.env.example`](project_code/.env.example) thành `project_code/.env` và điền `GEMINI_API_KEY`. Không có key thì Track C tự chạy offline bằng Expert Engine.

### 7.2. Lệnh CLI thống nhất (`cli.py`)

Chạy từ thư mục `project_code/`:

```bash
python cli.py all                      # train (dùng dataset đo sẵn) -> pentest 14 target -> Track C
python cli.py all --rebuild            # đo lại dataset hộp đen trước khi chạy toàn bộ pipeline
python cli.py build-data               # đo dataset thật (mặc định --dataset measured, --measured-per-class 200)
python cli.py train                    # train 6 model ML/DL (--epochs 24, --batch-size 64, --seed 42)
python cli.py audit --profile all      # pentest cả 14 target (hoặc --profile 0..13 cho 1 target)
python cli.py advise --provider auto   # Track C: auto | gemini | openai | ollama | expert_kb
python cli.py gui                      # mở giao diện web Streamlit (tương đương: streamlit run app.py)
```

Một số cờ bổ sung của `cli.py`: `--dataset {measured,synthetic}`, `--samples-per-class` (cho synthetic), `--api-key`, `--model-name`.

### 7.3. Chạy từng thành phần độc lập

Chạy từ thư mục `project_code/`:

```bash
# Track A — phân tích mật mã S-AES
python -m track_a_cryptanalysis.saes_experiment --quick      # chạy thử nhanh
python -m track_a_cryptanalysis.saes_experiment              # chạy đầy đủ (mặc định --seeds 11 22 33)

# Dataset đo thật & đánh giá baseline / OOD / ablation
python -m track_a_ml_dl.measured_dataset
python -m track_a_ml_dl.baselines

# Track B — probe matrix & conformance
python track_b_pentest/run_probe_matrix.py --per-class 20 --multi 10 --seed 2026
python track_b_pentest/conformance.py

# Dataset CVE & ánh xạ lớp -> CVE
python data/cve/fetch_nvd_cves.py --offline                  # build lại từ cache thô
python data/cve/build_class_mapping.py

# Sinh lại file tổng hợp số liệu
python docs/make_slide_numbers.py
```

---

## 8. Kiểm Thử (`pytest`)

Chạy từ thư mục `project_code/`:

```bash
python -m pytest -q tests
```

Bộ kiểm thử gồm **9 file (50 test)**:

| File test | Số test | Nội dung kiểm thử |
|---|---:|---|
| `tests/test_blackbox_service.py` | 13 | Hành vi thực của service hộp đen (10 lớp lỗi + an toàn, không rò rỉ nhãn). |
| `tests/test_probes.py` | 6 | Độ chính xác của probe `P0–P9` và luật bằng chứng. |
| `tests/test_cve_dataset.py` | 6 | Toàn vẹn dataset CVE, link NVD, CWE khớp lớp hoặc có `cwe_note`. |
| `tests/test_saes.py` | 6 | Cài đặt S-AES (ví dụ Musa 2003, round trip, bản NumPy vector hóa). |
| `tests/test_saes_experiment.py` | 5 | Split không rò rỉ khóa, pipeline thí nghiệm S-AES và brute-force. |
| `tests/test_measured_dataset.py` | 5 | Cấu trúc dataset đo thật, split theo service và quy tắc OOD. |
| `tests/test_reports_cve.py` | 4 | Báo cáo pentest & Track C chỉ gắn CVE hợp lệ đã kiểm tra. |
| `tests/test_track_a_eval.py` | 4 | Pipeline đánh giá và báo cáo Track A / baseline. |
| `tests/test_app_smoke.py` | 1 | Smoke test giao diện Streamlit (render không lỗi, tab S-AES & kiểm tra `0x0738`). |

---

## 9. Cấu Trúc Toàn Bộ Repository

```text
NT2205_NT219_Cryptography_Excercise-And-Project/
├── README.md
├── LICENSE
├── project_code/                       # Đồ án chính (Topic 02)
│   ├── app.py                          # Giao diện Streamlit (5 tab)
│   ├── cli.py                          # CLI thống nhất
│   ├── requirements.txt
│   ├── .env.example                    # Mẫu biến môi trường cho Track C (.env bị gitignore)
│   ├── track_a_cryptanalysis/          # saes.py, saes_experiment.py
│   ├── track_a_ml_dl/                  # dataset_builder.py, measured_dataset.py, models_dl.py,
│   │                                   # trainer_evaluator.py, baselines.py
│   ├── track_b_pentest/                # blackbox_service.py, probes.py, conformance.py,
│   │                                   # cve_refs.py, pentest_aes_server_and_auditor.py, run_probe_matrix.py
│   ├── track_c_llm_advisor/            # llm_security_advisor.py
│   ├── data/
│   │   ├── cve/                        # fetch_nvd_cves.py, build_class_mapping.py, raw/, CSV, JSON mapping
│   │   ├── raw/                        # Project Wycheproof JSON + nist_cavp/KAT_AES.zip
│   │   └── processed/                  # measured/ (dataset đo thật + logs/), saes/ (.npz), file synthetic cũ
│   ├── outputs/
│   │   ├── saved_models/               # Trọng số ML (.joblib), DL (.pt), scaler, evaluation_summary.json
│   │   ├── charts/                     # 7 biểu đồ chẩn đoán (Track A/bộ phân loại + Track B)
│   │   └── reports/                    # audit từng target, probe_matrix, conformance, baselines, saes, advisory
│   ├── docs/                           # DATA_SOURCES.md, SLIDE_NUMBERS.md, make_slide_numbers.py
│   └── tests/                          # 9 file kiểm thử (50 test)
├── weeky_task/                         # Mã nguồn bài tập thực hành Tuần 2–10
├── weekly_report/                      # Báo cáo tiến độ & bài nộp Tuần 2–13 (+ bonus-point)
└── doc/                                # Giáo trình, slide (newslide/oldslide), tài liệu ôn tập
```

Tóm tắt các bài tập trong [`weeky_task/`](weeky_task/):

| Thư mục | Chủ đề chính |
|---|---|
| `week02-codes/` | Mật mã cổ điển (Caesar, Affine, Atbash, Keyword, Substitution/PigPen, Homophonic, Hill 2×2/3×3), phân tích tần suất, hill climbing. |
| `Week03_Codes_implemented/` | Stream cipher (RC4, RC4-IBM, ChaCha20, ChaCha20-Poly1305, Chaotic Stream) và phân tích mật mã cơ bản/nâng cao. |
| `week04_codes/` | AES, phân tích AES và số học trường hữu hạn (`FiniteFiled.py`, `arithmetic.py`). |
| `Week05_AES_CPP_Service/` | Dịch vụ AES viết bằng C++ (`AES_CPP_Service`). |
| `Week06_codes/` | AES, RSA, RSA Cryptanalysis Lab và hướng dẫn OpenSSL. |
| `Week07_Codes/` | ElGamal, FFDHE, ephemeral key shares, phân tích mật mã & giao diện PyQt6. |
| `Week08_Codes/` | ECC (ECDHE, ECIES) và phân tích mật mã ECC. |
| `Week9-Codes/` | SHA, MAC và phân tích mật mã SHA/MAC. |
| `week10-Codes/` | Chữ ký số cổ điển & hậu lượng tử (`Classical_Signatures_PyQt6.py`, `PQC_Signatures_PyQt6.py`). |

---

## 10. Giới Hạn & Ghi Chú Triển Khai

- **Môi trường lab:** Các service kiểm thử đều do nhóm viết, lỗi cài sẵn và chỉ chạy trên `127.0.0.1`; `ProbeSession` chặn mọi host khác `127.0.0.1` / `localhost`. Chưa kiểm thử trên hệ thống thật bên ngoài.
- **Lớp KDF yếu (`F-WEAK-KEY`):** Chỉ phát hiện được khi mật khẩu nằm trong từ điển công khai của auditor (cố ý chỉ phủ một phần danh sách mật khẩu lab).
- **Kênh thời gian (`F-TIMING`):** Phụ thuộc phần cứng và tải máy; ngưỡng TVLA `4.5` được cố định trước thí nghiệm, không tinh chỉnh theo kết quả.
- **ML/DL giảm độ chính xác trên OOD:** Vì vậy verdict `PASS`/`FAIL` luôn lấy từ luật bằng chứng; model chỉ dùng tham khảo.
- **Dataset CVE NVD:** Số lượng CVE các năm gần đây (2024–2025) có thể thấp do NVD còn tồn đọng nhiều bản ghi chưa gắn CWE.
- **S-AES:** Chỉ là cipher giáo dục 16-bit (2 vòng) để kiểm chứng thí nghiệm phân tích mật mã có baseline; không liên quan đến độ an toàn thực tế của AES-128/192/256.

---

## 11. Giấy Phép & Ghi Nguồn

- Repository được phân phối theo tệp [`LICENSE`](LICENSE).
- Các nguồn dữ liệu bên thứ ba (OWASP Top 10:2025, Project Wycheproof, NIST CAVP) được liệt kê kèm license và SHA-256 tại [`project_code/docs/DATA_SOURCES.md`](project_code/docs/DATA_SOURCES.md).
- This product uses the NVD API but is not endorsed or certified by the NVD.
