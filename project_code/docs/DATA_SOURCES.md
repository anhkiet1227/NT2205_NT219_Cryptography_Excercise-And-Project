# Nguồn dữ liệu (data sources)

Mọi dữ liệu dùng trong đồ án đều là dữ liệu công khai hoặc dữ liệu lab do nhóm tự sinh.
Không có khóa hay dữ liệu thật của hệ thống nào.

## 1. OWASP Top 10:2025 — A04:2025 Cryptographic Failures

| Mục | Giá trị |
|---|---|
| Trang | https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/ |
| File gốc (ghim commit) | https://github.com/OWASP/Top10/blob/d4d000ec89ef2b2eb87de0eb7dcfa8c05f8dd966/2025/docs/en/A04_2025-Cryptographic_Failures.md |
| SHA-256 file gốc | `43d7da6637dc9d7ad7d9f7a017afc36123beb96c13d4e35d986f89bca341eaad` |
| Ngày truy cập | 2026-12-24 |
| Dùng cho | Danh sách 32 CWE ánh xạ vào A04:2025 → `data/cve/owasp_a04_2025_cwes.json` |
| License | CC BY-SA 4.0 (OWASP Top 10) |

Ghi chú: trong bản 2021 mục này là **A02:2021**. Bản 2025 xếp ở **A04:2025**.

## 2. NVD (National Vulnerability Database) — CVE API 2.0

| Mục | Giá trị |
|---|---|
| API | https://services.nvd.nist.gov/rest/json/cves/2.0 |
| Truy vấn | `cweId=<từng CWE của A04:2025>` (phân trang 2000), một số `keywordSearch` cho lỗi AES có CWE ngoài A04 (padding oracle, timing, thiếu MAC...), và `cveId` cho từng CVE trong catalog |
| Script | `data/cve/fetch_nvd_cves.py` (`--offline` để build lại từ cache) |
| Cache thô | `data/cve/raw/*.json.gz`, ngày tải và SHA-256 từng file trong `data/cve/manifest.json` |
| Kết quả | `nvd_a04_cves.csv`, `nvd_a04_aes_cves.csv`, `nvd_keyword_and_catalog_cves.csv`, `cve_stats.json` |
| License | Dữ liệu NVD là public domain (U.S. Government work); NVD yêu cầu ghi: "This product uses the NVD API but is not endorsed or certified by the NVD." |

This product uses the NVD API but is not endorsed or certified by the NVD.

Kết quả lần tải ngày 2026-12-24 (`data/cve/cve_stats.json`):

- 2.363 CVE trên NVD có ít nhất một CWE thuộc A04:2025. Trang OWASP ghi 2.185 CVE; con số
  khác nhau vì NVD đã thêm CVE sau thời điểm OWASP thống kê.
- 188 CVE trong số đó có mô tả nhắc tới AES, IV, nonce, GCM, CBC, ECB, padding oracle, KDF...
  (lọc bằng regex `AES_PATTERN` trong script). Bộ lọc theo từ khóa nên vẫn còn vài bản ghi
  không thật sự liên quan AES.
- CWE nhiều CVE nhất: CWE-319 (573), CWE-327 (431), CWE-347 (384), CWE-326 (349), CWE-330 (288).
- CWE-296, CWE-324, CWE-523 không có bản ghi nào trên NVD.
- Số CVE năm 2024–2025 thấp vì NVD còn tồn đọng nhiều CVE chưa được gắn CWE.

Ánh xạ 10 lớp lỗi → CWE → CVE: `data/cve/aes_class_cve_mapping.json`, sinh bằng
`data/cve/build_class_mapping.py`. CWE, CVSS và mô tả trong file này đọc thẳng từ cache NVD.
Khi CWE trên NVD khác CWE của lớp, lý do ghi ở trường `cwe_note`.
`tests/test_cve_dataset.py` kiểm tra mọi CVE trong catalog đều có trong cache, có link và
có CWE khớp lớp hoặc có ghi chú.

## 3. Project Wycheproof (C2SP)

| Mục | Giá trị |
|---|---|
| Repo | https://github.com/C2SP/wycheproof |
| Commit ghim | `d5f724a21e449bbf8f142e032a6bf86884f2851c` (2026-11-09), thư mục `testvectors_v1/` |
| File | `data/raw/aes_gcm_test.json` (316 test), `aes_cbc_pkcs5_test.json` (216), `aes_eax_test.json` (240), `aes_ccm_test.json` (552), `aes_cmac_test.json` (311) = 1.635 test |
| Kiểm tra | 5 file trong repo trùng từng byte với upstream ở commit trên (so SHA-256 ngày 2026-12-24) |
| SHA-256 | gcm `985e5ecc172e181e…`, cbc_pkcs5 `e45234427e10cf91…`, eax `70bb17651a8f8a3d…`, ccm `e713a981df1f2610…`, cmac `c1b441008b5355d8…` (đầy đủ: `shasum -a 256 data/raw/*.json`) |
| Dùng cho | `track_b_pentest/conformance.py`: chạy vector GCM và CBC-PKCS5 qua lõi mã hóa của từng loại service |
| License | Apache-2.0 |

## 4. NIST CAVP — AES Known Answer Tests

| Mục | Giá trị |
|---|---|
| URL | https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/KAT_AES.zip |
| SHA-256 | `a203b16c9246b2ebae31dee5de21a606be80cf78ceabaca37150236fa098eb60` |
| Lưu tại | `data/raw/nist_cavp/KAT_AES.zip` |
| Dùng cho | `conformance.py`: ECB và CBC (GFSbox, KeySbox, VarKey, VarTxt; khóa 128/192/256) |
| Chưa dùng | GCM test vectors: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip (SHA-256 `f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023`, 9 MB, không lưu vào repo) |
| License | Public domain (U.S. Government work) |

## 5. Dữ liệu lab tự sinh

- Service AES hộp đen: `track_b_pentest/blackbox_service.py`, sinh theo seed. Mật khẩu yếu trong
  `SERVICE_WEAK_PASSWORDS` là chuỗi phổ biến, không phải bí mật thật.
- Từ điển của auditor: `AUDITOR_PASSWORD_DICTIONARY` trong `track_b_pentest/probes.py`
  (mật khẩu phổ biến công khai). Cố ý chỉ phủ một phần danh sách của service.

## 6. Dataset đo từ service hộp đen (Track A, `data/processed/measured/`)

- Sinh bằng `python -m track_a_ml_dl.measured_dataset` (chạy trong `project_code/`), seed 42,
  code ở commit `5a6fc41`. Chạy ngày 2026-12-24 trên Intel i5-8500, 3 tiến trình, 338 s,
  1.684.145 request tới service trên 127.0.0.1.
- 2.660 mẫu, mỗi mẫu là một service khác nhau: train 1.540, val 330, test 330
  (140/30/30 mỗi lớp), OOD 440 (40 mỗi lớp), multi 20 (2 lỗi cùng lúc).
- Đặc trưng là giá trị probe đo được. Nhãn chỉ dùng làm đáp án.
- OOD: các biến thể không có trong train (xem `ood_rules` trong `dataset_metadata.json`).
- `logs/`: 57 log request/response mẫu (gzip) để kiểm tra lại bằng tay.
- Phần timing phụ thuộc máy, nên chạy lại sẽ không ra từng byte giống hệt; SHA-256 trong
  metadata là của lần chạy này.
