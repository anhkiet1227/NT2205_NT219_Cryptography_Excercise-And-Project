# Báo Cáo Tư Vấn An Ninh Mật Mã & Khuyến Nghị Khắc Phục (Track C)

- **Hệ Thống Mục Tiêu**: `High-Throughput Webhook & Event Bus Encryptor` (`Event-Driven Microservices`)
- **Endpoint / Môi Trường**: `127.0.0.1:55570`
- **Giao Thức & Thuật Toán**: `Async Webhook Payload Encryption (AES-GCM)` | `AES-128-GCM (Worker Pool Nonce Reuse / Wrap-Around)`
- **Kết Luận Pentest (6 Models ML/DL Track A)**: **`FAIL`** — `VULN_06_GCM_NONCE_REUSE_FORBIDDEN` (Độ tự tin: **97.52%**)
- **Tham Chiếu Tiêu Chuẩn**: `CWE-323: Reusing a Nonce, Key Pair in AES-GCM (Forbidden Attack)`

### Tóm Tắt Hạng Mục Kiểm Thử Pentest
- ❌ **PT-01 — Ciphertext Uniformity (Shannon Entropy)**: Đo được `7.750 bits/byte` (Ngưỡng yêu cầu: `>= 7.85 bits/byte`)
- ❌ **PT-02 — ECB 16-Byte Block Pattern Leakage**: Đo được `65.61%` (Ngưỡng yêu cầu: `<= 5.00%`)
- ❌ **PT-03 — IV/Nonce Uniqueness & Non-Zero Check**: Đo được `Unique 11.1%, Zero 0.0%` (Ngưỡng yêu cầu: `Unique >= 95%, Zero < 50%`)
- ❌ **PT-07 — Keystream XOR Reuse (GCM Nonce / CTR Reset)**: Đo được `0.471` (Ngưỡng yêu cầu: `<= 0.45`)

---

## 1. Tại Sao Pentest FAIL — Lỗ Hổng #6: AES-GCM Nonce Reuse / Forbidden Attack (CWE-323)
- **Chỉ số vi phạm**: `iv_uniqueness_ratio = 11.11%` (bắt buộc `100%`), `keystream_xor_leak_score = 0.471`.
- **Cơ chế toán học**: Khi 2 bản tin dùng chung `(Key, Nonce)` trong AES-GCM:
  1. **Mất bí mật**: $C_1 \oplus C_2 = P_1 \oplus P_2$ (Two-Time Pad).
  2. **Mất toàn vẹn (Forbidden Attack)**: $T_1 \oplus T_2 = \sum (C_{1,i} \oplus C_{2,i}) \cdot H^i$ trên $GF(2^{128})$ cho phép giải tìm khóa xác thực GHASH $H$ và giả mạo bất kỳ gói tin nào.

## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn
- **CVSS v3.1**: **9.1 (CRITICAL)** | **CWE-323** | Vi phạm **NIST SP 800-38D §8**.

## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code
- Sinh Nonce bằng bộ đếm 64-bit đơn điệu kết hợp Static IV (`iv_base ^ seq_num`) hoặc chuyển sang **AES-GCM-SIV (RFC 8452)** chống tái sử dụng Nonce.

```python
# [AFTER - PASS MONOTONIC NONCE + KEY ROTATION]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class SafeGCMSender:
    def __init__(self, key: bytes, salt_4b: bytes):
        self.aesgcm = AESGCM(key)
        self.salt = salt_4b
        self.counter = 0

    def encrypt(self, pt: bytes, aad: bytes) -> tuple[bytes, bytes]:
        if self.counter >= (1 << 32):
            raise RuntimeError('Key rotation required')
        nonce = self.salt + self.counter.to_bytes(8, 'big')
        self.counter += 1
        return nonce, self.aesgcm.encrypt(nonce, pt, aad)
```
