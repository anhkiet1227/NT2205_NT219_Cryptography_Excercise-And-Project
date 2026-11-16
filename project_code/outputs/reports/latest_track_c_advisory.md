# Báo Cáo Tư Vấn An Ninh Mật Mã & Khuyến Nghị Khắc Phục (Track C)

- **Hệ Thống Mục Tiêu**: `Web Privilege & Role Cookie Manager` (`Web Authorization Token`)
- **Endpoint / Môi Trường**: `127.0.0.1:63532`
- **Giao Thức & Thuật Toán**: `Signed-less Encrypted Session Cookie` | `AES-128-CBC (Unauthenticated Ciphertext — No HMAC / No AEAD)`
- **Kết Luận Pentest (6 Models ML/DL Track A)**: **`FAIL`** — `VULN_10_CBC_UNAUTHENTICATED_BITFLIP` (Độ tự tin: **98.10%**)
- **Tham Chiếu Tiêu Chuẩn**: `CWE-353 / CWE-345: Unauthenticated AES-CBC Ciphertext Malleability`

### Tóm Tắt Hạng Mục Kiểm Thử Pentest
- ❌ **PT-08 — AEAD Authentication Tag Strength & Forgery**: Đo được `TagNorm 0.00, Forge 0.0%` (Ngưỡng yêu cầu: `AEAD=1, TagNorm>=0.75, Forge<=5%`)
- ❌ **PT-09 — KDF Key Entropy & Bit-Flip Malleability**: Đo được `KDF 0.96, Malleability 0.92` (Ngưỡng yêu cầu: `KDF >= 0.70 & Malleability <= 0.25`)

---

## 1. Tại Sao Pentest FAIL — Lỗ Hổng #10: Unauthenticated AES-CBC Bit-Flipping (CWE-353)
- **Chỉ số vi phạm**: `ciphertext_malleability_score = 0.920` (ngưỡng `<= 0.25`), `aead_mode_flag = 0.0`, `auth_tag_bit_length_norm = 0.00`.
- **Cơ chế toán học**: AES-CBC chỉ mã hóa mà không xác thực tính toàn vẹn. Trong phép giải mã $P_i = D_K(C_i) \oplus C_{i-1}$, nếu kẻ tấn công sửa $C_{i-1}' = C_{i-1} \oplus \Delta$ (hoặc sửa $IV' = IV \oplus \Delta$), khối bản rõ $P_i$ bị biến đổi chính xác thành $P_i' = P_i \oplus \Delta$ (ví dụ lật `role=user` thành `role=admn`) mà ứng dụng không phát hiện giả mạo.

## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn
- **CVSS v3.1**: **8.0 (HIGH)** | **CWE-353 / CWE-345** | Vi phạm **NIST SP 800-38D** & **OWASP A02:2021**.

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
