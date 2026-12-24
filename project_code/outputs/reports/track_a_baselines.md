# Track A: so sánh với baseline (dataset đo thật)

Nguồn: `data/processed/measured/aes_dataset_tensors.npz`. Sinh lúc 2026-12-24T15:31:12. Số mẫu: {'train': 1540, 'val': 330, 'test': 330, 'ood': 440}.

| Phương pháp | Test acc | CI95 test | Test macro-F1 | OOD acc | CI95 OOD | OOD PASS/FAIL |
|---|---|---|---|---|---|---|
| Luật bằng chứng Track B (không học) | 97.0% | [95.2, 98.8] | 96.9% | 98.2% | [96.8, 99.3] | 98.2% |
| Đoán lớp đông nhất | 9.1% | [6.4, 12.4] | 1.5% | 9.1% | [6.7, 12.0] | 9.1% |
| Đối chứng nhãn xáo trộn (RF) | 7.0% | [4.2, 10.0] | 6.9% | 6.4% | [4.5, 8.9] | 86.6% |
| RF, 22 đặc trưng | 97.0% | [94.8, 98.8] | 96.9% | 85.7% | [82.0, 88.9] | 93.6% |
| RF, chỉ đặc trưng từ ciphertext | 83.6% | [79.8, 87.3] | 83.6% | 71.8% | [67.5, 76.4] | 88.6% |
| RF, bỏ nhóm `timing` | 96.7% | [94.5, 98.5] | 96.6% | 81.6% | [78.0, 85.4] | 93.9% |
| RF, bỏ nhóm `error_oracle` | 97.0% | [94.8, 98.8] | 96.9% | 83.6% | [79.8, 87.3] | 93.9% |
| RF, bỏ nhóm `iv_nonce` | 90.3% | [87.1, 93.6] | 90.5% | 86.8% | [83.6, 89.9] | 89.1% |
| RF, bỏ nhóm `kdf` | 91.8% | [88.6, 94.8] | 91.8% | 79.5% | [75.7, 83.6] | 87.7% |
| RF, bỏ nhóm `ciphertext_stats` | 97.3% | [95.2, 98.8] | 97.2% | 85.9% | [82.4, 89.3] | 93.6% |

## 6 model đã train (outputs/saved_models/evaluation_summary.json)

| Model | Test acc | CI95 | Macro-F1 | OOD acc | CI95 OOD | OOD macro-F1 |
|---|---|---|---|---|---|---|
| ML_RandomForest | 97.0% | [94.8, 98.8] | 96.9% | 90.7% | [87.9, 93.4] | 89.5% |
| ML_HistGradientBoosting | 96.4% | [93.9, 98.2] | 96.4% | 80.5% | [76.8, 84.1] | 77.3% |
| ML_SVM_RBF | 96.4% | [94.2, 98.2] | 96.3% | 89.3% | [86.4, 92.0] | 89.1% |
| DL_CryptoMLP | 96.4% | [94.2, 98.2] | 96.3% | 92.0% | [89.3, 94.5] | 92.1% |
| DL_Crypto1DCNN | 97.0% | [95.1, 98.8] | 96.9% | 88.9% | [85.9, 91.8] | 87.9% |
| DL_CryptoBiLSTM | 97.0% | [95.1, 98.8] | 96.9% | 91.4% | [88.6, 93.9] | 91.1% |

## F1 từng lớp (RandomForest)

| Lớp | Test F1 | OOD F1 |
|---|---|---|
| SECURE_AES_GCM_BASELINE | 85.7% | 89.7% |
| VULN_01_AES_ECB_PATTERN_LEAK | 100.0% | 100.0% |
| VULN_02_CBC_STATIC_ZERO_IV | 100.0% | 40.0% |
| VULN_03_CBC_PREDICTABLE_SEQ_IV | 100.0% | 100.0% |
| VULN_04_CBC_PKCS7_PADDING_ORACLE | 100.0% | 97.6% |
| VULN_05_CBC_TIMING_SIDE_CHANNEL | 100.0% | 98.8% |
| VULN_06_GCM_NONCE_REUSE_FORBIDDEN | 100.0% | 72.7% |
| VULN_07_CTR_KEYSTREAM_REUSE | 100.0% | 100.0% |
| VULN_08_GCM_TRUNCATED_WEAK_TAG | 100.0% | 97.4% |
| VULN_09_WEAK_KDF_HARDCODED_KEY | 80.0% | 88.9% |
| VULN_10_CBC_UNAUTHENTICATED_BITFLIP | 100.0% | 100.0% |

RF qua 5 seed: test 97.0% ± 0.0%, OOD 87.6% ± 2.0%.

Ghi chú:
- Service là service lab có lỗi cài sẵn; ngưỡng luật cố định từ trước, không chỉnh theo kết quả.
- Dòng `RF, 22 đặc trưng` train trên đặc trưng thô; RF trong bảng 6 model train trên đặc trưng đã chuẩn hóa.
  Trên OOD hai con số lệch nhau vài điểm; độ lệch giữa các seed ở trên cho thấy OOD của RF dao động cỡ đó.
- Đối chứng nhãn xáo trộn có PASS/FAIL OOD cao chỉ vì 10/11 lớp là FAIL, đoán FAIL gần như luôn đúng.
