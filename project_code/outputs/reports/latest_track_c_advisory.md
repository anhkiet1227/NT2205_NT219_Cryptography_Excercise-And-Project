# Báo Cáo Tư Vấn An Ninh Mật Mã & Khuyến Nghị Khắc Phục (Track C)

- **Hệ Thống Mục Tiêu**: `Web Privilege & Role Cookie Manager` (`Web Authorization Token`)
- **Endpoint / Môi Trường**: `127.0.0.1:62899`
- **Giao Thức & Thuật Toán**: `Signed-less Encrypted Session Cookie` | `AES-128-CBC (Unauthenticated Ciphertext — No HMAC / No AEAD)`
- **Kết Luận Pentest (luật bằng chứng Track B)**: **`FAIL`** — `VULN_10_CBC_UNAUTHENTICATED_BITFLIP`
- **Model Track A (tham khảo)**: `VULN_10_CBC_UNAUTHENTICATED_BITFLIP` (97.13%)

### Findings, Bằng Chứng & CVE Tham Chiếu
- **F-MALLEABLE** (CWE-353, HIGH): Không xác thực bản mã: sửa bit được chấp nhận và đổi bản rõ
  - Bằng chứng: `{"probe": "P4_tamper", "trials": [{"pos": 5, "mask": 32, "accepted": true, "predictable": true}, {"pos": 9, "mask": 1, "accepted": true, "predictable": true}, {"pos": 2, "mask": 8, "accepted": true, "predictable": true}], "also_padding_oracle": {"invalid_token": 254, "ok": 1}}`
  - CVE thật cùng loại lỗi (đã đối chiếu NVD): [CVE-2025-30156](https://nvd.nist.gov/vuln/detail/CVE-2025-30156) — Ceph CephX mã hóa ticket bằng AES-128-CBC không xác thực.; [CVE-2025-68931](https://nvd.nist.gov/vuln/detail/CVE-2025-68931) — Jervis dùng AES/CBC/PKCS5Padding không xác thực, bị sửa ciphertext.; [CVE-2026-149853](https://nvd.nist.gov/vuln/detail/CVE-2026-149853) — Perl Cookie mã hóa không xác thực, client sửa được giá trị.
- Nhóm OWASP: [OWASP A04:2025 Cryptographic Failures (A02:2021 cũ)](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/)

### Checklist Ngưỡng Đặc Trưng (tham khảo, không dùng để kết luận)
- ❌ **PT-05 — PKCS#7 Padding Oracle Error Differentiation**: Đo được `100.0%` (Ngưỡng yêu cầu: `<= 15.0%`)
- ❌ **PT-08 — AEAD Authentication Tag Strength & Forgery**: Đo được `TagNorm 0.00, Forge 0.0%` (Ngưỡng yêu cầu: `AEAD=1, TagNorm>=0.75, Forge<=5%`)
- ❌ **PT-09 — KDF Key Entropy & Bit-Flip Malleability**: Đo được `KDF 1.00, Malleability 1.00` (Ngưỡng yêu cầu: `KDF >= 0.70 & Malleability <= 0.25`)

---

## 1. Tại Sao Pentest FAIL — Lỗ Hổng #10: Unauthenticated AES-CBC Bit-Flipping (CWE-353)
- **Chỉ số vi phạm**: `ciphertext_malleability_score = 1.000` (ngưỡng `<= 0.25`), `aead_mode_flag = 0.0`, `auth_tag_bit_length_norm = 0.00`.
- **Cơ chế toán học**: AES-CBC chỉ mã hóa mà không xác thực tính toàn vẹn. Trong phép giải mã $P_i = D_K(C_i) \oplus C_{i-1}$, nếu kẻ tấn công sửa $C_{i-1}' = C_{i-1} \oplus \Delta$ (hoặc sửa $IV' = IV \oplus \Delta$), khối bản rõ $P_i$ bị biến đổi chính xác thành $P_i' = P_i \oplus \Delta$ (ví dụ lật `role=user` thành `role=admn`) mà ứng dụng không phát hiện giả mạo.

## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn
- **CVSS v3.1**: **8.0 (HIGH)** | **CWE-353 / CWE-345** | Vi phạm **NIST SP 800-38D** & **OWASP A04:2025 (A02:2021 cũ)**.

## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code
- Bắt buộc dùng **AEAD (`AESGCM`)** để mọi hành vi sửa đổi dù chỉ 1 bit trên ciphertext/nonce/AAD đều bị từ chối với lỗi xác thực Tag.

```python
# [BEFORE - FAIL CWE-353]
# ct = Cipher(algorithms.AES(app_key), modes.CBC(iv)).encryptor().update(padded_role)

# [AFTER - PASS AEAD INTEGRITY PROTECTION]
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def seal_role_cookie(app_key_32b: bytes, role_json: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(app_key_32b).encrypt(nonce, role_json, aad=b'auth-cookie-v2')
```
