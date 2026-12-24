# Track A: dự đoán bit khóa S-AES bằng neural network

Sinh bởi `python -m track_a_cryptanalysis.saes_experiment` lúc 2026-12-24T16:05:31 (380.2 s), commit `c5c0cff`.
Cipher: S-AES (Musa et al. 2003), 16-bit block, 16-bit key. Mô hình tấn công: known plaintext: input P||C bits, label = 16 key bits.
Kích thước: {'train': 100000, 'val': 20000, 'test': 20000}, seed [11, 22, 33]. Ngẫu nhiên = 50%.

## Độ chính xác bit khóa trên tập test

| Vòng | Split | Phương pháp | Bit acc (TB seed) | ± std | CI95 (seed đầu) | Bit tốt nhất | Đúng cả 16 bit |
|---|---|---|---|---|---|---|---|
| 1 | iid | Logistic (tuyến tính) | 49.99% | 0.08 | [49.93–50.28] | k1 50.26% | 0.003% |
| 1 | iid | Đoán bit đa số | 50.03% | 0.05 | [49.88–50.22] | k7 50.65% | 0.000% |
| 1 | iid | MLP 3 lớp ẩn | 54.02% | 0.15 | [53.70–54.06] | k13 64.33% | 0.007% |
| 1 | iid | MLP, nhãn xáo trộn (đối chứng) | 50.00% | 0.04 | [49.78–50.14] | k7 50.51% | 0.000% |
| 1 | key | Logistic (tuyến tính) | 49.96% | 0.01 | [49.79–50.13] | k10 50.30% | 0.002% |
| 1 | key | Đoán bit đa số | 49.83% | 0.11 | [49.55–49.91] | k14 50.24% | 0.000% |
| 1 | key | MLP 3 lớp ẩn | 54.04% | 0.08 | [53.77–54.11] | k13 64.29% | 0.008% |
| 1 | key | MLP, nhãn xáo trộn (đối chứng) | 50.04% | 0.07 | [49.95–50.28] | k7 50.41% | 0.002% |
| 2 | iid | Logistic (tuyến tính) | 49.96% | 0.01 | [49.77–50.11] | k12 50.34% | 0.002% |
| 2 | iid | Đoán bit đa số | 50.10% | 0.08 | [50.02–50.35] | k3 50.33% | 0.003% |
| 2 | iid | MLP 3 lớp ẩn | 50.01% | 0.05 | [49.92–50.24] | k9 50.29% | 0.002% |
| 2 | iid | MLP, nhãn xáo trộn (đối chứng) | 50.11% | 0.07 | [49.87–50.21] | k6 50.48% | 0.000% |
| 2 | key | Logistic (tuyến tính) | 50.04% | 0.06 | [49.82–50.17] | k7 50.20% | 0.002% |
| 2 | key | Đoán bit đa số | 49.86% | 0.07 | [49.73–50.08] | k1 50.31% | 0.000% |
| 2 | key | MLP 3 lớp ẩn | 49.92% | 0.16 | [49.73–50.09] | k13 50.32% | 0.000% |
| 2 | key | MLP, nhãn xáo trộn (đối chứng) | 49.83% | 0.05 | [49.74–50.07] | k1 50.26% | 0.000% |

Bit k0 là bit cao nhất của khóa. `key` = khóa ở test chưa từng xuất hiện khi train; `iid` = khóa lấy ngẫu nhiên từ toàn bộ 2^16 cho mọi tập.

## Đường học (MLP, split theo khóa)

| Vòng | Số mẫu train | Bit acc | CI95 |
|---|---|---|---|
| 1 | 10,000 | 51.30% | [51.14–51.47] |
| 1 | 30,000 | 51.93% | [51.75–52.10] |
| 1 | 100,000 | 53.93% | [53.75–54.12] |
| 1 | 300,000 | 55.16% | [54.99–55.35] |
| 2 | 10,000 | 49.99% | [49.83–50.17] |
| 2 | 30,000 | 49.90% | [49.72–50.07] |
| 2 | 100,000 | 49.90% | [49.73–50.09] |
| 2 | 300,000 | 49.87% | [49.70–50.06] |

## Tấn công cổ điển: vét cạn 2^16 khóa (known plaintext)

| Vòng | Số cặp (P,C) | Khóa đúng nằm trong ứng viên | Số ứng viên TB | Max | Ra đúng 1 khóa | Phép mã hóa | Giây/lần |
|---|---|---|---|---|---|---|---|
| 1 | 1 | 100% | 1.76 | 5 | 46.0% | 65,536 | 0.002 |
| 1 | 2 | 100% | 1.00 | 1 | 100.0% | 131,072 | 0.004 |
| 2 | 1 | 100% | 2.12 | 5 | 33.0% | 65,536 | 0.004 |
| 2 | 2 | 100% | 1.00 | 1 | 100.0% | 131,072 | 0.008 |

## File dataset

- `data/processed/saes/saes_r1_key_seed11.npz` sha256 `ba5f51f133f39a42…`
- `data/processed/saes/saes_r1_key_seed22.npz` sha256 `75e8acf98948e66f…`
- `data/processed/saes/saes_r1_key_seed33.npz` sha256 `dfb582bc9e0a007b…`
- `data/processed/saes/saes_r1_iid_seed11.npz` sha256 `36a275c93a42f89c…`
- `data/processed/saes/saes_r1_iid_seed22.npz` sha256 `fc4ffa0a4a2a9bd1…`
- `data/processed/saes/saes_r1_iid_seed33.npz` sha256 `bed35fd2f67e6de8…`
- `data/processed/saes/saes_r2_key_seed11.npz` sha256 `601320df4d4056f1…`
- `data/processed/saes/saes_r2_key_seed22.npz` sha256 `d99538b8d21002ea…`
- `data/processed/saes/saes_r2_key_seed33.npz` sha256 `37697cf656055a32…`
- `data/processed/saes/saes_r2_iid_seed11.npz` sha256 `0c9d1d4c36070d6f…`
- `data/processed/saes/saes_r2_iid_seed22.npz` sha256 `2c47cdaadcb3bb3d…`
- `data/processed/saes/saes_r2_iid_seed33.npz` sha256 `f39eaccfda24456f…`
