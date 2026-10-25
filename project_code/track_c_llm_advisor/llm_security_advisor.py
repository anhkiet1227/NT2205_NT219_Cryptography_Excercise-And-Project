"""
Track C: LLM Cryptographic Vulnerability Explanation & Remediation Advisor.
Takes the JSON detection report produced by Track A & Track B, constructs a
standards-grounded prompt (NIST SP 800-38A/D, NIST SP 800-52r2, RFC 8446, CWE),
and generates a comprehensive security analysis and remediation patch via
Gemini API / OpenAI-compatible API / Ollama or the built-in Expert Knowledge Engine.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, Any, Optional

import requests


def build_llm_advisor_prompt(audit_report: Dict[str, Any]) -> str:
    """Build a structured prompt from Track A + Track B telemetry for the LLM."""
    det = audit_report["track_a_detection"]
    prof = audit_report["server_profile"]
    feat = audit_report["telemetry_features"]

    return f"""Bạn là Chuyên gia Kiểm toán Mật mã học & An ninh Giao thức TLS (Cryptographic Security Auditor).
Hãy phân tích báo cáo phát hiện lỗ hổng tự động từ hệ thống Machine Learning & Deep Learning (Track A) trên môi trường triển khai thực tế (Track B) dưới đây và đưa ra khuyến nghị khắc phục chi tiết:

### 1. Thông tin Triển khai Server (Track B)
- Endpoint: {audit_report.get('endpoint')}
- Giao thức: {prof.get('protocol')}
- Cipher Suite: {prof.get('cipher_suite')}
- CWE Tham chiếu: {prof.get('cwe_id')}
- Đoạn mã triển khai hiện tại:
```python
{prof.get('code_snippet')}
```

### 2. Kết quả Chẩn đoán từ Mô hình ML & DL (Track A)
- Kết luận đồng thuận (Ensemble Consensus): **{det.get('consensus_class_name')}**
- Độ tự tin (Confidence): **{det.get('consensus_confidence', 0)*100:.2f}%**
- Dự đoán từng model:
{json.dumps(det.get('model_predictions', {}), indent=2, ensure_ascii=False)}

### 3. Chỉ số Telemetry Mật mã & Kênh kề đo đạc được
- Entropy bản mã (Shannon Entropy): {feat.get('ciphertext_shannon_entropy')} bits/byte
- Tỷ lệ trùng lặp khối 16-byte (ECB Block Collision Rate): {feat.get('ecb_block_collision_rate')*100:.2f}%
- Tỷ lệ duy nhất của IV/Nonce (IV Uniqueness Ratio): {feat.get('iv_uniqueness_ratio')*100:.2f}%
- Tự tương quan chuỗi IV (IV Sequential Autocorrelation): {feat.get('iv_sequential_autocorr')}
- Kiểm định kênh kề thời gian Welch's t-test (TVLA |t|-stat): {feat.get('tvla_welch_t_stat')} (Ngưỡng an toàn <= 4.5)
- Chênh lệch thời gian xử lý Padding (Padding Timing Delta): {feat.get('padding_error_timing_delta_us')} us

### Yêu cầu đầu ra:
1. **Chẩn đoán & Giải thích Nguyên nhân Toán học / Mật mã học** (dựa trên các chỉ số telemetry thực tế ở trên).
2. **Đánh giá Rủi ro & Ánh xạ Tiêu chuẩn Quốc tế** (CWE, CVSS v3.1, NIST SP 800-38A/D, NIST SP 800-52 Rev 2, RFC 8446).
3. **Khuyến nghị Khắc phục Kiến trúc & Cấu hình TLS/AES**.
4. **Mã nguồn Vá lỗi An toàn (Secure Code Patch - Python Cryptography & Cấu hình OpenSSL/TLS)**.
"""


def generate_vulnerability_advisory(
    audit_report: Dict[str, Any],
    output_dir: Path,
    provider: str = "auto",
    api_key: str = "",
    model_name: str = "",
    log_fn=print,
) -> Dict[str, Any]:
    """
    Generate Track C vulnerability explanation and remediation recommendations.
    Supports:
      - provider='gemini' (uses GEMINI_API_KEY or passed api_key)
      - provider='openai' (uses OPENAI_API_KEY or passed api_key)
      - provider='ollama' (calls local Ollama server at http://127.0.0.1:11434)
      - provider='expert_kb' or fallback when no external key is provided
    """
    prompt = build_llm_advisor_prompt(audit_report)
    advisory_md: Optional[str] = None
    used_engine = "Built-in NIST/RFC/CWE Cryptographic Expert Engine"

    gemini_key = api_key.strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    openai_key = api_key.strip() or os.environ.get("OPENAI_API_KEY", "").strip()

    if provider in ("gemini", "auto") and gemini_key:
        try:
            m_name = model_name.strip() or "gemini-2.5-flash"
            log_fn(f"[Track C] Đang gọi Google Gemini API ({m_name})...")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{m_name}:generateContent?key={gemini_key}"
            resp = requests.post(
                url,
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=30,
            )
            resp.raise_for_status()
            data = resp.json()
            advisory_md = data["candidates"][0]["content"]["parts"][0]["text"]
            used_engine = f"Google Gemini API ({m_name})"
        except Exception as exc:
            log_fn(f"[Track C] Gemini API không khả dụng ({exc}), chuyển sang Expert Engine chuẩn NIST/RFC...")

    elif provider == "openai" and openai_key:
        try:
            m_name = model_name.strip() or "gpt-4o-mini"
            log_fn(f"[Track C] Đang gọi OpenAI API ({m_name})...")
            resp = requests.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}", "Content-Type": "application/json"},
                json={"model": m_name, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
                timeout=30,
            )
            resp.raise_for_status()
            advisory_md = resp.json()["choices"][0]["message"]["content"]
            used_engine = f"OpenAI API ({m_name})"
        except Exception as exc:
            log_fn(f"[Track C] OpenAI API không khả dụng ({exc}), chuyển sang Expert Engine chuẩn NIST/RFC...")

    elif provider == "ollama":
        try:
            m_name = model_name.strip() or "llama3"
            log_fn(f"[Track C] Đang gọi Local Ollama ({m_name})...")
            resp = requests.post(
                "http://127.0.0.1:11434/api/generate",
                json={"model": m_name, "prompt": prompt, "stream": False},
                timeout=45,
            )
            resp.raise_for_status()
            advisory_md = resp.json().get("response")
            used_engine = f"Local Ollama ({m_name})"
        except Exception as exc:
            log_fn(f"[Track C] Ollama không phản hồi ({exc}), chuyển sang Expert Engine chuẩn NIST/RFC...")

    if not advisory_md:
        advisory_md = _synthesize_expert_advisory(audit_report)

    reports_dir = output_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    md_path = reports_dir / "latest_track_c_advisory.md"
    md_path.write_text(advisory_md, encoding="utf-8")

    log_fn(f"[Track C] Đã xuất báo cáo phân tích lỗ hổng & khuyến nghị tại: {md_path}")
    return {
        "engine_used": used_engine,
        "prompt": prompt,
        "advisory_markdown": advisory_md,
        "advisory_path": str(md_path),
    }


def _synthesize_expert_advisory(audit_report: Dict[str, Any]) -> str:
    """Deterministic standards-compliant advisory generator tailored to live Track A & B metrics."""
    det = audit_report["track_a_detection"]
    prof = audit_report["server_profile"]
    feat = audit_report["telemetry_features"]
    cls_id = det["consensus_class_id"]
    cls_name = det["consensus_class_name"]
    conf = det["consensus_confidence"] * 100.0

    header = (
        f"# Báo Cáo Chẩn Đoán Lỗ Hổng Mật Mã & Khuyến Nghị Khắc Phục (Track C)\n\n"
        f"- **Endpoint Kiểm Toán**: `{audit_report.get('endpoint')}`\n"
        f"- **Giao thức & Cipher Suite**: `{prof.get('protocol')}` | `{prof.get('cipher_suite')}`\n"
        f"- **Kết Luận Đồng Thuận (6 Models ML/DL Track A)**: **`{cls_name}`** (Độ tự tin: **{conf:.2f}%**)\n"
        f"- **Tham Chiếu Tiêu Chuẩn**: `{prof.get('cwe_id')}`\n\n---\n\n"
    )

    if cls_id == 0:
        return header + (
            f"## 1. Phân Tích Chỉ Số Telemetry & Xác Nhận An Toàn\n"
            f"Hệ thống ML/DL ở Track A xác nhận triển khai đạt chuẩn an toàn với các chỉ số thực nghiệm:\n"
            f"- **Tỷ lệ trùng lặp khối 16-byte (`ecb_block_collision_rate`)**: `{feat['ecb_block_collision_rate']*100:.2f}%` (Không rò rỉ mẫu khối).\n"
            f"- **Độ duy nhất Nonce (`iv_uniqueness_ratio`)**: `{feat['iv_uniqueness_ratio']*100:.2f}%` với khoảng cách Hamming trung bình `{feat['iv_hamming_dist_mean']:.3f}` (Chuẩn ngẫu nhiên CSPRNG).\n"
            f"- **Kiểm định kênh kề thời gian TVLA (`tvla_welch_t_stat`)**: `|t| = {feat['tvla_welch_t_stat']:.2f} < 4.5` (Thực thi Constant-Time, không rò rỉ thời gian xác thực Tag).\n\n"
            f"## 2. Khuyến Nghị Duy Trì Bảo Mật (Defense-in-Depth theo NIST SP 800-38D & RFC 8446)\n"
            f"1. **Quản lý vòng đời khóa phiên (Key Rotation)**: Thực hiện `KeyUpdate` của TLS 1.3 hoặc xoay khóa sau tối đa $2^{{24.5}}$ bản ghi để đảm bảo xác suất đụng độ Nonce $\\le 2^{{-32}}$.\n"
            f"2. **Sử dụng phần cứng tăng tốc AES-NI**: Luôn bật tập lệnh phần cứng `AES-NI` và `PCLMULQDQ` trong OpenSSL để ngăn chặn hoàn toàn rò rỉ Cache-Timing.\n"
        )

    elif cls_id == 1:
        return header + (
            f"## 1. Giải Thích Nguyên Nhân Lỗ Hổng: AES-ECB Pattern Leakage (CWE-327)\n"
            f"Mô hình ML/DL phát hiện bất thường nghiêm trọng trong cấu trúc bản mã:\n"
            f"- **Tỷ lệ trùng lặp khối 16-byte (`ecb_block_collision_rate`)**: Đạt mức **`{feat['ecb_block_collision_rate']*100:.2f}%`** (trong khi chế độ an toàn là `0.00%`).\n"
            f"- **Không có tính ngẫu nhiên hóa IV (`iv_uniqueness_ratio`)**: `{feat['iv_uniqueness_ratio']*100:.2f}%`.\n"
            f"- **Bản chất toán học**: Trong chế độ **ECB (Electronic Codebook)**, mỗi khối bản rõ 128-bit $P_i$ được mã hóa độc lập thành $C_i = E_K(P_i)$. Do đó, nếu $P_i = P_j$ (ví dụ: HTTP Header, Cookie phiên, cấu trúc JSON lặp lại), thì $C_i = C_j$. Kẻ tấn công có thể nhận diện mẫu dữ liệu, thực hiện **Block Replay / Reordering** mà không cần biết khóa $K$.\n\n"
            f"## 2. Ánh Xạ Tiêu Chuẩn & Mức Độ Nghiêm Trọng\n"
            f"- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm).\n"
            f"- **CVSS v3.1 Base Score**: **7.5 (HIGH)** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`.\n"
            f"- **Tiêu chuẩn vi phạm**: NIST SP 800-38A (Mục 5.1) và RFC 8446 (TLS 1.3 loại bỏ hoàn toàn các chế độ không có AEAD).\n\n"
            f"## 3. Khuyến Nghị & Mã Nguồn Vá Lỗi (Remediation Patch)\n"
            f"- **Loại bỏ ngay lập tức `modes.ECB()`**. Chuyển sang chế độ mã hóa có xác thực **AES-GCM (AEAD)** theo chuẩn NIST SP 800-38D.\n\n"
            f"```python\n"
            f"# [TRƯỚC KHI VÁ - LỖ HỔNG CWE-327]\n"
            f"# cipher = Cipher(algorithms.AES(session_key), modes.ECB())\n\n"
            f"# [SAU KHI VÁ - CHUẨN AN TOÀN TLS 1.3 / NIST SP 800-38D]\n"
            f"import os\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def encrypt_tls_record_secure(session_key: bytes, plaintext: bytes, seq_num: int) -> tuple[bytes, bytes]:\n"
            f"    aesgcm = AESGCM(session_key)\n"
            f"    nonce = os.urandom(12)  # 96-bit CSPRNG Nonce duy nhất cho mỗi bản ghi\n"
            f"    aad = f'TLS13-SEQ-{{seq_num}}'.encode('ascii')\n"
            f"    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, aad)\n"
            f"    return nonce, ciphertext_with_tag\n"
            f"```\n"
        )

    elif cls_id == 2:
        return header + (
            f"## 1. Giải Thích Nguyên Nhân Lỗ Hổng: AES-CBC Static / Predictable IV (CWE-329 / BEAST)\n"
            f"Mô hình ML/DL phát hiện lỗi khởi tạo Vector Khởi Tạo (IV) trong chế độ AES-CBC:\n"
            f"- **Tự tương quan chuỗi IV (`iv_sequential_autocorr`)**: Cao bất thường ở mức **`{feat['iv_sequential_autocorr']:.4f}`** (chuẩn CSPRNG $\\approx 0.0$).\n"
            f"- **Khoảng cách Hamming trung bình giữa các IV liên tiếp (`iv_hamming_dist_mean`)**: Chỉ đạt **`{feat['iv_hamming_dist_mean']:.4f}`** (chuẩn ngẫu nhiên là $\\approx 0.50$).\n"
            f"- **Bản chất toán học**: Trong AES-CBC, khối đầu tiên được tính bằng $C_1 = E_K(P_1 \\oplus IV)$. Nếu $IV$ cố định hoặc tăng tuần tự có thể dự đoán được ($IV_{{next}} = IV + 1$), kẻ tấn công biết trước $IV_{{next}}$ và có thể thực hiện tấn công **Chosen-Plaintext Attack (CPA / BEAST Attack - CVE-2011-3389)** bằng cách chọn $P_1' = P_{{guess}} \\oplus IV_{{old}} \\oplus IV_{{next}}$ để kiểm tra xem $C_1' == C_1$ hay không.\n\n"
            f"## 2. Ánh Xạ Tiêu Chuẩn & Mức Độ Nghiêm Trọng\n"
            f"- **CWE**: CWE-329 (Generation of Predictable IV with CBC Mode).\n"
            f"- **CVSS v3.1 Base Score**: **7.4 (HIGH)**.\n"
            f"- **Tiêu chuẩn vi phạm**: NIST SP 800-38A (Phụ lục C: Yêu cầu IV trong CBC phải là Unpredictable / CSPRNG).\n\n"
            f"## 3. Khuyến Nghị & Mã Nguồn Vá Lỗi (Remediation Patch)\n"
            f"1. **Giải pháp ưu tiên**: Nâng cấp lên **TLS 1.3 (`TLS_AES_256_GCM_SHA384`)**.\n"
            f"2. **Nếu bắt buộc duy trì AES-CBC**: Phải sinh IV mới hoàn toàn từ bộ sinh số ngẫu nhiên mật mã (`os.urandom(16)`) cho mỗi bản ghi và áp dụng **Encrypt-then-MAC (RFC 7366)**.\n\n"
            f"```python\n"
            f"# [TRƯỚC KHI VÁ - LỖ HỔNG CWE-329]\n"
            f"# iv = (base_iv + counter).to_bytes(16, 'big')  # IV dự đoán được!\n\n"
            f"# [SAU KHI VÁ - CSPRNG IV + ENCRYPT-THEN-MAC]\n"
            f"import os, hmac, hashlib\n"
            f"from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            f"from cryptography.hazmat.primitives import padding\n\n"
            f"def encrypt_cbc_etm_secure(enc_key: bytes, mac_key: bytes, plaintext: bytes) -> bytes:\n"
            f"    iv = os.urandom(16)  # Bắt buộc dùng CSPRNG để không thể dự đoán\n"
            f"    padder = padding.PKCS7(128).padder()\n"
            f"    padded = padder.update(plaintext) + padder.finalize()\n"
            f"    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))\n"
            f"    ct = cipher.encryptor().update(padded) + cipher.encryptor().finalize()\n"
            f"    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()  # Encrypt-then-MAC\n"
            f"    return iv + ct + tag\n"
            f"```\n"
        )

    elif cls_id == 3:
        return header + (
            f"## 1. Giải Thích Nguyên Nhân Lỗ Hổng: TLS AES-CBC Padding & Timing Oracle (CWE-385 / Lucky13)\n"
            f"Các mô hình ML và đặc biệt là **1D-CNN / BiLSTM** phát hiện rò rỉ kênh kề thời gian (Timing Side-Channel) rõ rệt:\n"
            f"- **Kiểm định thống kê TVLA Welch's t-test (`tvla_welch_t_stat`)**: **`|t| = {feat['tvla_welch_t_stat']:.2f}`**, vượt xa ngưỡng rò rỉ chuẩn quốc tế **`4.5`** (tương ứng độ tin cậy thống kê $> 99.999\\%$).\n"
            f"- **Chênh lệch thời gian xử lý Padding (`padding_error_timing_delta_us`)**: **`{feat['padding_error_timing_delta_us']:.2f} us`**.\n"
            f"- **Bản chất toán học**: Server sử dụng cấu trúc **MAC-then-Encrypt** (`Ciphertext = CBC_Encrypt(Plaintext || MAC || Padding)`). Khi giải mã, nếu PKCS#7 Padding sai, Server thoát sớm mà không tính HMAC-SHA256. Kẻ tấn công gửi các khối bản mã biến đổi $C_{{i-1}}'$ và đo thời gian phản hồi để biết khi nào $P_i' = D_K(C_i) \\oplus C_{{i-1}}'$ kết thúc bằng `0x01`, từ đó giải mã toàn bộ bản rõ từng byte một mà không cần khóa!\n\n"
            f"## 2. Ánh Xạ Tiêu Chuẩn & Mức Độ Nghiêm Trọng\n"
            f"- **CWE & CVE**: CWE-385 (Covert Timing Channel), CWE-203 (Observable Discrepancy), CVE-2013-0169 (Lucky13).\n"
            f"- **CVSS v3.1 Base Score**: **7.4 (HIGH)**.\n"
            f"- **Tiêu chuẩn vi phạm**: NIST SP 800-52 Rev. 2 (Yêu cầu vô hiệu hóa CBC cipher suites hoặc bắt buộc dùng AEAD / Encrypt-then-MAC).\n\n"
            f"## 3. Khuyến Nghị & Mã Nguồn Vá Lỗi (Remediation Patch)\n"
            f"1. **Giải pháp triệt để**: Vô hiệu hóa các Cipher Suite CBC trong TLS 1.2 và chuyển sang **AEAD (`TLS_AES_256_GCM_SHA384` hoặc `TLS_CHACHA20_POLY1305_SHA256`)**.\n"
            f"2. **Nếu dùng CBC**: Đổi sang **Encrypt-then-MAC (kiểm tra HMAC bằng `hmac.compare_digest` ở chế độ Constant-Time TRƯỚC khi giải mã và bỏ padding)**.\n\n"
            f"```python\n"
            f"# [TRƯỚC KHI VÁ - LỖ HỔNG TIMING & PADDING ORACLE (MAC-then-Encrypt)]\n"
            f"# padded_pt = cbc_decrypt(key, iv, ct)\n"
            f"# if not check_pkcs7_padding(padded_pt): return Error()  # <-- Thoát sớm làm lộ thời gian!\n\n"
            f"# [SAU KHI VÁ - KIỂM TRA MAC CONSTANT-TIME TRƯỚC KHI GIẢI MÃ (Encrypt-then-MAC)]\n"
            f"import hmac, hashlib\n"
            f"from cryptography.hazmat.primitives import padding\n\n"
            f"def decrypt_cbc_constant_time(enc_key: bytes, mac_key: bytes, iv: bytes, ct: bytes, recv_tag: bytes) -> bytes:\n"
            f"    expected_tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()\n"
            f"    # So sánh MAC hoàn toàn Constant-Time TRƯỚC khi chạm vào bản mã hoặc padding\n"
            f"    if not hmac.compare_digest(expected_tag, recv_tag):\n"
            f"        raise ValueError('BAD_RECORD_MAC')\n"
            f"    padded_pt = cbc_decrypt_raw(enc_key, iv, ct)\n"
            f"    unpadder = padding.PKCS7(128).unpadder()\n"
            f"    return unpadder.update(padded_pt) + unpadder.finalize()\n"
            f"```\n"
        )

    else:
        return header + (
            f"## 1. Giải Thích Nguyên Nhân Lỗ Hổng: AES-GCM Nonce Reuse (CWE-323 / Forbidden Attack)\n"
            f"Mô hình ML/DL phát hiện lỗi chí mạng trong quản lý Nonce của chế độ xác thực AES-GCM:\n"
            f"- **Tỷ lệ duy nhất của Nonce (`iv_uniqueness_ratio`)**: Sụt giảm nghiêm trọng xuống chỉ còn **`{feat['iv_uniqueness_ratio']*100:.2f}%`** (yêu cầu bắt buộc của AES-GCM là **`100.00%`**).\n"
            f"- **Điểm bất thường Wycheproof (`wycheproof_anomaly_score`)**: `{feat['wycheproof_anomaly_score']:.2f}`.\n"
            f"- **Bản chất toán học (Thảm họa kép của GCM Nonce Reuse)**:\n"
            f"  1. **Mất hoàn toàn tính bí mật (Confidentiality Loss)**: AES-GCM mã hóa luồng dạng CTR: $C_1 = P_1 \\oplus \\text{{Keystream}}(K, N)$ và $C_2 = P_2 \\oplus \\text{{Keystream}}(K, N)$. Khi dùng lại cùng Nonce $N$, kẻ tấn công tính được $C_1 \\oplus C_2 = P_1 \\oplus P_2$ (Two-Time Pad).\n"
            f"  2. **Phá vỡ tính toàn vẹn & Giả mạo bản tin (Forbidden Attack trên $GF(2^{{128}})$)**: Tag xác thực được tính bằng đa thức GHASH trên trường hữu hạn $GF(2^{{128}})$ với khóa xác thực $H = E_K(0^{{128}})$. Hai bản mã có cùng Nonce $N$ tạo thành phương trình đa thức bậc thấp theo $H$: $T_1 \\oplus T_2 = \\sum (C_{{1,i}} \\oplus C_{{2,i}}) \\cdot H^i$, cho phép giải tìm nghiệm $H$ và giả mạo (forge) mọi gói tin tiếp theo!\n\n"
            f"## 2. Ánh Xạ Tiêu Chuẩn & Mức Độ Nghiêm Trọng\n"
            f"- **CWE**: CWE-323 (Reusing a Nonce, Key Pair in Encryption).\n"
            f"- **CVSS v3.1 Base Score**: **9.1 (CRITICAL)** — Mất cả Confidentiality và Integrity.\n"
            f"- **Tiêu chuẩn vi phạm**: NIST SP 800-38D (Mục 8: Ràng buộc tuyệt đối về tính duy nhất của IV/Nonce).\n\n"
            f"## 3. Khuyến Nghị & Mã Nguồn Vá Lỗi (Remediation Patch)\n"
            f"1. **Cơ chế Nonce chuẩn TLS 1.3 (RFC 8446 Mục 5.3)**: Kết hợp `iv_static` (12 byte sinh từ HKDF) XOR với số thứ tự bản ghi 64-bit (`seq_num`) tăng đơn điệu và xoay khóa trước khi tràn.\n"
            f"2. **Hoặc dùng `AES-GCM-SIV` (RFC 8452)**: Chế độ Nonce-Misuse Resistant AEAD.\n\n"
            f"```python\n"
            f"# [TRƯỚC KHI VÁ - LỖ HỔNG CWE-323 (Tái sử dụng Nonce)]\n"
            f"# nonce = static_nonce_pool[counter % 2]\n\n"
            f"# [SAU KHI VÁ - CƠ CHẾ DERIVED PER-RECORD NONCE CHUẨN TLS 1.3 (RFC 8446)]\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"class SecureTLS13RecordLayer:\n"
            f"    def __init__(self, key: bytes, static_iv_12b: bytes):\n"
            f"        self.aesgcm = AESGCM(key)\n"
            f"        self.static_iv_int = int.from_bytes(static_iv_12b, 'big')\n"
            f"        self.seq_num = 0\n"
            f"        self.max_records = (1 << 24)  # Bắt buộc KeyUpdate trước ngưỡng an toàn NIST\n\n"
            f"    def encrypt_record(self, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:\n"
            f"        if self.seq_num >= self.max_records:\n"
            f"            raise RuntimeError('KeyUpdate required: Nonce exhaustion threshold reached')\n"
            f"        nonce_int = self.static_iv_int ^ self.seq_num\n"
            f"        nonce = nonce_int.to_bytes(12, 'big')\n"
            f"        self.seq_num += 1\n"
            f"        return nonce, self.aesgcm.encrypt(nonce, plaintext, aad)\n"
            f"```\n"
        )

