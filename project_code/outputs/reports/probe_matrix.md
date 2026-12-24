# Probe matrix: luật bằng chứng trên biến thể service ngẫu nhiên

Sinh bởi `project_code/track_b_pentest/run_probe_matrix.py --per-class 20 --seed 2026` lúc 2026-12-24T14:49:52 (93.5 s, 193430 request). Mỗi lớp 20 biến thể, seed 2026.

- PASS/FAIL đúng: 97.3%
- Báo nhầm trên service an toàn (FP): 0.0%
- Bỏ sót service có lỗi (FN): 3.0%
- Lớp chính đúng: 97.3%
- Service hai lỗi: tìm đủ cả hai 9/10, ít nhất một 10/10

| Lớp | n | Phát hiện / PASS sạch | Lớp chính đúng | Finding đã bắn | Biến thể bị sót |
|---|---|---|---|---|---|
| 0 SECURE_AES_GCM_BASELINE | 20 | 20/20 | 20/20 | - | - |
| 1 VULN_01_AES_ECB_PATTERN_LEAK | 20 | 20/20 | 20/20 | F-ECB×20 | - |
| 2 VULN_02_CBC_STATIC_ZERO_IV | 20 | 20/20 | 20/20 | F-STATIC-IV×20 | - |
| 3 VULN_03_CBC_PREDICTABLE_SEQ_IV | 20 | 20/20 | 20/20 | F-PREDICTABLE-IV×20 | - |
| 4 VULN_04_CBC_PKCS7_PADDING_ORACLE | 20 | 20/20 | 20/20 | F-PADDING-ORACLE×20 | - |
| 5 VULN_05_CBC_TIMING_SIDE_CHANNEL | 20 | 20/20 | 20/20 | F-TIMING×20 | - |
| 6 VULN_06_GCM_NONCE_REUSE_FORBIDDEN | 20 | 20/20 | 20/20 | F-GCM-NONCE-REUSE×20 | - |
| 7 VULN_07_CTR_KEYSTREAM_REUSE | 20 | 20/20 | 20/20 | F-CTR-KEYSTREAM-REUSE×20, F-MALLEABLE×20 | - |
| 8 VULN_08_GCM_TRUNCATED_WEAK_TAG | 20 | 20/20 | 20/20 | F-WEAK-TAG×20 | - |
| 9 VULN_09_WEAK_KDF_HARDCODED_KEY | 20 | 14/20 | 14/20 | F-WEAK-KEY×14 | cbc_etm_weak_kdf_md5, cbc_etm_weak_kdf_sha256, cbc_etm_weak_kdf_zero_pad16, gcm_weak_kdf_zero_pad16 |
| 10 VULN_10_CBC_UNAUTHENTICATED_BITFLIP | 20 | 20/20 | 20/20 | F-MALLEABLE×20 | - |
