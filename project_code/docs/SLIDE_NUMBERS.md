# Số liệu cho slide và báo cáo

File này sinh tự động bằng `python docs/make_slide_numbers.py` (chạy trong `project_code/`).
Mỗi mục ghi file nguồn; muốn đổi số thì chạy lại thí nghiệm rồi sinh lại file này, không sửa tay.

## 1. Dataset CVE theo OWASP A04:2025

Nguồn: `data/cve/cve_stats.json`, `data/cve/owasp_a04_2025_cwes.json`

- Số CWE ánh xạ vào A04:2025: 32 (OWASP ghi 2,185 CVE)
- CVE trên NVD thuộc các CWE đó: 2,363 (tải 2026-12-24)
- Trong đó liên quan AES/IV/nonce/KDF: 188
- CWE nhiều CVE nhất: CWE-319 (573), CWE-327 (431), CWE-347 (384), CWE-326 (349), CWE-330 (288)
- Mức CVSS: HIGH 992, MEDIUM 968, CRITICAL 308, LOW 95

Ánh xạ lớp lỗi → CVE (nguồn: `data/cve/aes_class_cve_mapping.json`):

| Lớp | CWE | CVE (NVD) |
|---|---|---|
| 1 AES-ECB pattern leakage | CWE-327 | [CVE-2020-11500](https://nvd.nist.gov/vuln/detail/CVE-2020-11500), [CVE-2022-28382](https://nvd.nist.gov/vuln/detail/CVE-2022-28382), [CVE-2002-1697](https://nvd.nist.gov/vuln/detail/CVE-2002-1697) |
| 2 AES-CBC static / all-zero IV | CWE-329, CWE-1204 | [CVE-2025-0714](https://nvd.nist.gov/vuln/detail/CVE-2025-0714), [CVE-2023-48056](https://nvd.nist.gov/vuln/detail/CVE-2023-48056), [CVE-2025-1241](https://nvd.nist.gov/vuln/detail/CVE-2025-1241) |
| 3 AES-CBC predictable / sequential IV | CWE-329 | [CVE-2022-46397](https://nvd.nist.gov/vuln/detail/CVE-2022-46397), [CVE-2011-3389](https://nvd.nist.gov/vuln/detail/CVE-2011-3389) |
| 4 AES-CBC padding oracle (distinct errors) | CWE-209, CWE-203 | [CVE-2010-3332](https://nvd.nist.gov/vuln/detail/CVE-2010-3332), [CVE-2016-2107](https://nvd.nist.gov/vuln/detail/CVE-2016-2107), [CVE-2026-29146](https://nvd.nist.gov/vuln/detail/CVE-2026-29146) |
| 5 CBC MAC-then-encrypt timing oracle (Lucky13-like) | CWE-208, CWE-385, CWE-203 | [CVE-2013-0169](https://nvd.nist.gov/vuln/detail/CVE-2013-0169), [CVE-2018-10844](https://nvd.nist.gov/vuln/detail/CVE-2018-10844), [CVE-2026-32935](https://nvd.nist.gov/vuln/detail/CVE-2026-32935) |
| 6 AES-GCM nonce reuse | CWE-323 | [CVE-2026-81019](https://nvd.nist.gov/vuln/detail/CVE-2026-81019), [CVE-2026-59099](https://nvd.nist.gov/vuln/detail/CVE-2026-59099), [CVE-2016-0270](https://nvd.nist.gov/vuln/detail/CVE-2016-0270) |
| 7 AES-CTR keystream reuse | CWE-323 | [CVE-2023-22912](https://nvd.nist.gov/vuln/detail/CVE-2023-22912), [CVE-2026-56369](https://nvd.nist.gov/vuln/detail/CVE-2026-56369), [CVE-2017-13077](https://nvd.nist.gov/vuln/detail/CVE-2017-13077) |
| 8 AES-GCM short / truncated tag accepted | CWE-347, CWE-354 | [CVE-2023-37464](https://nvd.nist.gov/vuln/detail/CVE-2023-37464), [CVE-2026-32313](https://nvd.nist.gov/vuln/detail/CVE-2026-32313), [CVE-2025-54887](https://nvd.nist.gov/vuln/detail/CVE-2025-54887) |
| 9 Weak key derivation / low-entropy key | CWE-916, CWE-321, CWE-326 | [CVE-2026-118991](https://nvd.nist.gov/vuln/detail/CVE-2026-118991), [CVE-2026-8881](https://nvd.nist.gov/vuln/detail/CVE-2026-8881), [CVE-2020-13777](https://nvd.nist.gov/vuln/detail/CVE-2020-13777) |
| 10 Unauthenticated AES-CBC (bit-flip malleability) | CWE-353, CWE-345 | [CVE-2025-30156](https://nvd.nist.gov/vuln/detail/CVE-2025-30156), [CVE-2025-68931](https://nvd.nist.gov/vuln/detail/CVE-2025-68931), [CVE-2026-149853](https://nvd.nist.gov/vuln/detail/CVE-2026-149853) |

## 2. Kiểm tra implementation AES bằng vector chuẩn

Nguồn: `outputs/reports/conformance_results.json`

- NIST CAVP KAT_AES (ECB+CBC): 4156/4156
- Wycheproof AES-GCM, secure_gcm_tag128: valid 116/116, invalid bị từ chối 81/81, bỏ qua 119
- Wycheproof AES-GCM, gcm_nonce_reuse (class 6): valid 116/116, invalid bị từ chối 81/81, bỏ qua 119
- Wycheproof AES-GCM, gcm_accepts_truncated_tag (class 8): valid 116/116, invalid bị từ chối 81/81, bỏ qua 119
- Wycheproof AES-CBC-PKCS5, cbc_no_mac (class 10): valid 72/72, invalid bị từ chối 144/144, bỏ qua 0
- Wycheproof AES-CBC-PKCS5, cbc_static_iv_no_mac (class 2+10): valid 72/72, invalid bị từ chối 144/144, bỏ qua 0
- Ý nghĩa: Conformance checks that the AES code computes correctly and rejects malformed input. Variants with nonce reuse or truncated-tag acceptance can still pass every vector here; those weaknesses are caught only by the black-box probes (P3, P5).

## 3. Luật bằng chứng trên biến thể service ngẫu nhiên (probe matrix)

Nguồn: `outputs/reports/probe_matrix.json` (chi tiết: `probe_matrix.md`)

- Lệnh: `project_code/track_b_pentest/run_probe_matrix.py --per-class 20 --seed 2026`, 230 service, 193,430 request, 93.5 s
- PASS/FAIL đúng: 97.3%; lớp chính đúng: 97.3%
- Báo nhầm trên service an toàn: 0.0%; bỏ sót service có lỗi: 3.0%
- Service hai lỗi: {"n": 10, "all_labels_found": 9, "at_least_one_found": 10}

## 4. Pentest các target có tên

Nguồn: `outputs/reports/all_profiles_audit_summary.json`

- PASS/FAIL đúng (luật): 14/14
- Lớp lỗi đúng — luật: 14/14, model (tham khảo): 14/14
- Tổng request: 10,935

| Target | Kỳ vọng | Verdict (luật) | Findings | Model | Request |
|---|---|---|---|---|---|
| T00 PASS_01_API_GATEWAY_JWE | PASS | PASS | - | SECURE_AES_GCM_BASELINE | 675 |
| T01 PASS_02_POSTGRES_TDE_COLUMN | PASS | PASS | - | SECURE_AES_GCM_BASELINE | 675 |
| T02 PASS_03_MOBILE_PAYMENT_VAULT | PASS | PASS | - | SECURE_AES_GCM_BASELINE | 675 |
| T03 PASS_04_CLOUD_S3_ENVELOPE | PASS | PASS | - | SECURE_AES_GCM_BASELINE | 675 |
| T04 FAIL_01_ECOMMERCE_COOKIE_ECB | FAIL | FAIL | F-ECB | VULN_01_AES_ECB_PATTERN_LEAK | 920 |
| T05 FAIL_02_HOSPITAL_DB_STATIC_IV | FAIL | FAIL | F-STATIC-IV | VULN_02_CBC_STATIC_ZERO_IV | 930 |
| T06 FAIL_03_FINBUS_PREDICTABLE_IV | FAIL | FAIL | F-PREDICTABLE-IV | VULN_03_CBC_PREDICTABLE_SEQ_IV | 930 |
| T07 FAIL_04_SSO_PADDING_ORACLE | FAIL | FAIL | F-PADDING-ORACLE | VULN_04_CBC_PKCS7_PADDING_ORACLE | 922 |
| T08 FAIL_05_VPN_TIMING_CHANNEL | FAIL | FAIL | F-TIMING | VULN_05_CBC_TIMING_SIDE_CHANNEL | 922 |
| T09 FAIL_06_WEBHOOK_GCM_NONCE_REUSE | FAIL | FAIL | F-GCM-NONCE-REUSE | VULN_06_GCM_NONCE_REUSE_FORBIDDEN | 675 |
| T10 FAIL_07_IOT_CTR_KEYSTREAM_REUSE | FAIL | FAIL | F-CTR-KEYSTREAM-REUSE, F-MALLEABLE | VULN_07_CTR_KEYSTREAM_REUSE | 667 |
| T11 FAIL_08_LICENSE_GCM_SHORT_TAG | FAIL | FAIL | F-WEAK-TAG | VULN_08_GCM_TRUNCATED_WEAK_TAG | 672 |
| T12 FAIL_09_BACKUP_WEAK_KDF_KEY | FAIL | FAIL | F-WEAK-KEY | VULN_09_WEAK_KDF_HARDCODED_KEY | 675 |
| T13 FAIL_10_ROLE_COOKIE_BITFLIP | FAIL | FAIL | F-MALLEABLE | VULN_10_CBC_UNAUTHENTICATED_BITFLIP | 922 |

## 5. Dataset đo từ service hộp đen

Nguồn: `data/processed/measured/dataset_metadata.json`

- 2,660 service, 1,684,145 request, 338.1 s, seed 42, commit `5a6fc41`
- train: 1540, val: 330, test: 330, ood: 440, multi: 20

## 6. Track A: model so với baseline

Nguồn: `outputs/reports/track_a_baselines.json`, `outputs/saved_models/evaluation_summary.json`

| Phương pháp | Test acc | CI95 | OOD acc | CI95 OOD |
|---|---|---|---|---|
| Luật bằng chứng Track B | 97.0% | [95.2–98.8] | 98.2% | [96.8–99.3] |
| Đoán lớp đông nhất | 9.1% | [6.4–12.4] | 9.1% | [6.7–12.0] |
| Nhãn xáo trộn (RF) | 7.0% | [4.2–10.0] | 6.4% | [4.5–8.9] |
| RF chỉ đặc trưng ciphertext | 83.6% | [79.8–87.3] | 71.8% | [67.5–76.4] |
| ML_RandomForest | 97.0% | [94.8–98.8] | 90.7% | [87.9–93.4] |
| ML_HistGradientBoosting | 96.4% | [93.9–98.2] | 80.5% | [76.8–84.1] |
| ML_SVM_RBF | 96.4% | [94.2–98.2] | 89.3% | [86.4–92.0] |
| DL_CryptoMLP | 96.4% | [94.2–98.2] | 92.0% | [89.3–94.5] |
| DL_Crypto1DCNN | 97.0% | [95.1–98.8] | 88.9% | [85.9–91.8] |
| DL_CryptoBiLSTM | 97.0% | [95.1–98.8] | 91.4% | [88.6–93.9] |

Bỏ từng nhóm đặc trưng (RF):

- bỏ `timing`: test 96.7%, OOD 81.6%
- bỏ `error_oracle`: test 97.0%, OOD 83.6%
- bỏ `iv_nonce`: test 90.3%, OOD 86.8%
- bỏ `kdf`: test 91.8%, OOD 79.5%
- bỏ `ciphertext_stats`: test 97.3%, OOD 85.9%

## 7. Track A: dự đoán bit khóa S-AES bằng neural network

Nguồn: `outputs/reports/saes_experiments.json` (chi tiết: `saes_experiments.md`)

- S-AES (Musa et al. 2003), 16-bit block, 16-bit key; known plaintext: input P||C bits, label = 16 key bits
- Mỗi lần: {'train': 100000, 'val': 20000, 'test': 20000}, seed [11, 22, 33], commit `c5c0cff`, 380.2 s
- Mức ngẫu nhiên: 50%

| Vòng | Split | Phương pháp | Bit đúng (TB seed) | CI95 (seed đầu) | Đúng cả 16 bit |
|---|---|---|---|---|---|
| 1 | iid | linear | 49.99% | [49.93–50.28] | 0.003% |
| 1 | iid | majority_bit | 50.03% | [49.88–50.22] | 0.000% |
| 1 | iid | mlp | 54.02% | [53.70–54.06] | 0.007% |
| 1 | iid | mlp_random_labels | 50.00% | [49.78–50.14] | 0.000% |
| 1 | key | linear | 49.96% | [49.79–50.13] | 0.002% |
| 1 | key | majority_bit | 49.83% | [49.55–49.91] | 0.000% |
| 1 | key | mlp | 54.04% | [53.77–54.11] | 0.008% |
| 1 | key | mlp_random_labels | 50.04% | [49.95–50.28] | 0.002% |
| 2 | iid | linear | 49.96% | [49.77–50.11] | 0.002% |
| 2 | iid | majority_bit | 50.10% | [50.02–50.35] | 0.003% |
| 2 | iid | mlp | 50.01% | [49.92–50.24] | 0.002% |
| 2 | iid | mlp_random_labels | 50.11% | [49.87–50.21] | 0.000% |
| 2 | key | linear | 50.04% | [49.82–50.17] | 0.002% |
| 2 | key | majority_bit | 49.86% | [49.73–50.08] | 0.000% |
| 2 | key | mlp | 49.92% | [49.73–50.09] | 0.000% |
| 2 | key | mlp_random_labels | 49.83% | [49.74–50.07] | 0.000% |

Đường học (MLP, split theo khóa): 1 vòng/10,000 mẫu: 51.30%, 1 vòng/30,000 mẫu: 51.93%, 1 vòng/100,000 mẫu: 53.93%, 1 vòng/300,000 mẫu: 55.16%, 2 vòng/10,000 mẫu: 49.99%, 2 vòng/30,000 mẫu: 49.90%, 2 vòng/100,000 mẫu: 49.90%, 2 vòng/300,000 mẫu: 49.87%

Vét cạn 2^16 khóa: 1 vòng, 1 cặp: khóa đúng trong ứng viên 100%, TB 1.76 ứng viên; 1 vòng, 2 cặp: khóa đúng trong ứng viên 100%, TB 1.00 ứng viên; 2 vòng, 1 cặp: khóa đúng trong ứng viên 100%, TB 2.12 ứng viên; 2 vòng, 2 cặp: khóa đúng trong ứng viên 100%, TB 1.00 ứng viên

## 8. Giới hạn cần nói rõ khi trình bày

- Service là service lab do nhóm viết, lỗi cài sẵn; chưa thử trên hệ thống thật bên ngoài.
- Lớp KDF yếu chỉ bắt được khi mật khẩu nằm trong từ điển của auditor (cố ý chỉ phủ một phần).
- Kết quả timing phụ thuộc máy và tải; ngưỡng TVLA 4.5 cố định từ trước.
- Model ML/DL giảm rõ trên OOD; vì vậy kết luận PASS/FAIL lấy từ luật bằng chứng, model chỉ tham khảo.
- Số CVE theo năm 2024–2025 thấp do NVD còn tồn đọng CVE chưa gắn CWE.
