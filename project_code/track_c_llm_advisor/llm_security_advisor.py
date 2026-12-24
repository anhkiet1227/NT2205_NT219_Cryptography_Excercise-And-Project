"""
Track C: Lightweight LLM Cryptographic Pentest Advisor (Google AI Studio / Gemini + Built-in Expert Engine).
Reads Google AI Studio API configuration from `project_code/.env`, evaluates Track B pentest
results (PASS or FAIL across 11 classes: 1 Secure Baseline + 10 AES Vulnerabilities),
explains why a target passed or failed, and delivers concrete remediation guidance & patches.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Any, List, Optional

import requests

from track_b_pentest.cve_refs import findings_markdown

PROJECT_CODE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ENV_PATH = PROJECT_CODE_DIR / ".env"

LIGHTWEIGHT_GEMINI_MODELS: List[str] = [
    "gemini-3.1-flash-lite",
    "gemini-flash-lite-latest",
    "gemini-flash-latest",
    "gemini-2.5-flash",
]


def load_env_config(env_path: Optional[Path] = None) -> Dict[str, str]:
    """Load `.env` variables safely without exposing secrets or requiring external packages."""
    path = env_path or DEFAULT_ENV_PATH
    parsed: Dict[str, str] = {}

    if path.exists():
        try:
            from dotenv import dotenv_values  # type: ignore

            raw_vals = dotenv_values(path)
            parsed = {str(k): str(v or "") for k, v in raw_vals.items() if k}
        except Exception:
            for line in path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k:
                    parsed[k] = v

    for k, v in parsed.items():
        if v and not os.environ.get(k):
            os.environ[k] = v

    gemini_key = (
        os.environ.get("GEMINI_API_KEY", "").strip()
        or os.environ.get("GOOGLE_API_KEY", "").strip()
        or parsed.get("GEMINI_API_KEY", "").strip()
        or parsed.get("GOOGLE_API_KEY", "").strip()
    )
    gemini_model = (
        os.environ.get("GEMINI_MODEL", "").strip()
        or parsed.get("GEMINI_MODEL", "").strip()
        or "gemini-3.1-flash-lite"
    )
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip() or parsed.get("OPENAI_API_KEY", "").strip()

    return {
        "env_path": str(path),
        "env_exists": "1" if path.exists() else "0",
        "GEMINI_API_KEY": gemini_key,
        "GEMINI_MODEL": gemini_model,
        "OPENAI_API_KEY": openai_key,
    }


def save_env_config(api_key: str, model_name: str = "gemini-3.1-flash-lite", env_path: Optional[Path] = None) -> Path:
    """Save or update Google AI Studio API key & light model name into `project_code/.env`."""
    path = env_path or DEFAULT_ENV_PATH
    clean_key = api_key.strip()
    clean_model = model_name.strip() or "gemini-3.1-flash-lite"

    content = (
        "# Google AI Studio (Gemini API) configuration for Track C LLM Security Advisor\n"
        "# Get a key at https://aistudio.google.com/apikey\n"
        f"GEMINI_API_KEY={clean_key}\n"
        f"GEMINI_MODEL={clean_model}\n"
    )
    path.write_text(content, encoding="utf-8")
    os.environ["GEMINI_API_KEY"] = clean_key
    os.environ["GEMINI_MODEL"] = clean_model
    return path


def build_llm_advisor_prompt(audit_report: Dict[str, Any]) -> str:
    """Build a concise, standards-grounded prompt from Track B pentest telemetry for a light LLM."""
    det = audit_report["track_a_detection"]
    prof = audit_report["server_profile"]
    feat = audit_report["telemetry_features"]
    checklist = audit_report.get("pentest_checklist", [])
    verdict = audit_report.get("pentest_verdict", det.get("pentest_status", "FAIL"))

    findings = audit_report.get("findings", [])
    findings_text = findings_markdown(findings)
    rule_name = audit_report.get("rule_detected_class_name", det.get("consensus_class_name"))
    failed_items = [f"- {c['check_id']} ({c['name']}): đo={c['metric']} | chuẩn={c['threshold']}" for c in checklist if c["status"] == "FAIL"]
    failed_text = "\n".join(failed_items) if failed_items else "- Không có hạng mục nào vi phạm."

    if verdict == "PASS":
        task_block = """### Yêu cầu đầu ra (Hệ thống đạt trạng thái PASS):
1. **Xác nhận trạng thái An toàn**: Tóm tắt ngắn gọn lý do hệ thống vượt qua các bài kiểm thử Pentest và phân tích các chỉ số mật mã quan trọng nhất (Entropy, IV uniqueness, TVLA timing, AEAD tag, KDF).
2. **Khuyến nghị duy trì bảo mật (Defense-in-Depth)**: Đưa ra 3 khuyến nghị vận hành thực tế cho đúng ngữ cảnh hệ thống trên (chu kỳ xoay khóa Key Rotation, tăng tốc phần cứng AES-NI, giám sát cấu hình CI/CD)."""
    else:
        task_block = """### Yêu cầu đầu ra (Hệ thống bị FAIL — Phát hiện lỗ hổng AES):
1. **Giải thích nguyên nhân tại sao Pentest FAIL**: Chỉ rõ các hạng mục/chỉ số đo đạc vi phạm ngưỡng và bản chất toán học của lỗ hổng bị khai thác.
2. **Đánh giá rủi ro thực tế trong ngữ cảnh hệ thống**: Kịch bản tấn công cụ thể vào hệ thống đang pentest + ánh xạ chuẩn (CWE, CVSS v3.1, NIST SP 800-38A/D/132, OWASP A04:2025 (A02:2021 cũ)).
3. **Hướng dẫn sửa chữa & Mã nguồn vá lỗi (Before vs After)**: Cung cấp các bước khắc phục cụ thể kèm đoạn code Python `cryptography` an toàn thay thế đoạn code hiện tại."""

    return f"""Bạn là Chuyên gia Pentest Mật mã học (Cryptographic Security Auditor). Hãy phân tích báo cáo Pentest tự động bên dưới bằng tiếng Việt rõ ràng, súc tích, chính xác kỹ thuật.

### 1. Thông tin Hệ thống Mục tiêu (Track B Pentest Target)
- Hệ thống: {prof.get('system_name', prof.get('name'))}
- Ngữ cảnh / Lĩnh vực: {prof.get('domain', 'Enterprise Application')}
- Giao thức / Kiến trúc: {prof.get('protocol')}
- Thuật toán cấu hình: {prof.get('cipher_suite')}
- Đoạn mã do chủ hệ thống cung cấp (chỉ để gợi ý bản vá; kết luận lấy từ bằng chứng bên dưới):
```python
{prof.get('code_snippet')}
```

### 2. Kết quả Pentest (Track B, kết luận theo luật bằng chứng)
- **KẾT LUẬN PENTEST**: **{verdict}** — lớp lỗi chính: **{rule_name}**
- Findings, bằng chứng đo được và CVE thật cùng loại (đã đối chiếu NVD):
{findings_text}
- Model ML/DL Track A (chỉ tham khảo): **{det.get('consensus_class_name')}** ({det.get('consensus_confidence', 0)*100:.2f}%), {det.get('pass_models_count', 0)} PASS / {det.get('fail_models_count', 0)} FAIL; khớp với luật: {audit_report.get('model_rule_agreement')}
- Các hạng mục checklist FAIL:
{failed_text}

Quy tắc: chỉ trích dẫn CVE có trong danh sách trên, không thêm CVE khác. Nếu model và luật mâu thuẫn, nói rõ là cần người kiểm tra.

### 3. Telemetry Mật mã & Kênh kề đo đạc trực tiếp
- Shannon Entropy: {feat.get('ciphertext_shannon_entropy')} bits/byte | ECB Block Collision: {feat.get('ecb_block_collision_rate', 0)*100:.2f}%
- IV/Nonce Uniqueness: {feat.get('iv_uniqueness_ratio', 0)*100:.2f}% | IV Zero Ratio: {feat.get('iv_zero_byte_ratio', 0)*100:.2f}% | IV Seq Autocorr: {feat.get('iv_sequential_autocorr')}
- Padding Oracle Error Leak: {feat.get('padding_oracle_error_leak_rate', 0)*100:.1f}% | TVLA Welch |t|: {feat.get('tvla_welch_t_stat')} (Δt={feat.get('padding_error_timing_delta_us')} µs)
- Keystream XOR Leak: {feat.get('keystream_xor_leak_score')} | Tag Length Norm: {feat.get('auth_tag_bit_length_norm')} | Tag Forgery Rate: {feat.get('tag_forgery_acceptance_rate', 0)*100:.1f}%
- KDF Key Entropy: {feat.get('key_derivation_entropy_score')} | Bit-Flip Malleability: {feat.get('ciphertext_malleability_score')} | AEAD Flag: {feat.get('aead_mode_flag')}

{task_block}
"""


def generate_vulnerability_advisory(
    audit_report: Dict[str, Any],
    output_dir: Path,
    provider: str = "auto",
    api_key: str = "",
    model_name: str = "",
    env_path: Optional[Path] = None,
    log_fn=print,
) -> Dict[str, Any]:
    """
    Generate Track C pentest verdict explanation & remediation recommendations.
    Loads `.env` automatically and uses lightweight Google AI Studio Gemini models
    when `GEMINI_API_KEY` is provided; otherwise falls back seamlessly to the
    built-in NIST/OWASP/CWE Cryptographic Expert Engine.
    """
    env_cfg = load_env_config(env_path)
    prompt = build_llm_advisor_prompt(audit_report)
    advisory_md: Optional[str] = None
    used_engine = "Built-in NIST/OWASP/CWE Cryptographic Expert Engine"
    fallback_reason = ""

    gemini_key = api_key.strip() or env_cfg.get("GEMINI_API_KEY", "").strip()
    openai_key = api_key.strip() or env_cfg.get("OPENAI_API_KEY", "").strip()
    preferred_gemini_model = model_name.strip() or env_cfg.get("GEMINI_MODEL", "gemini-3.1-flash-lite")

    if provider in ("gemini", "auto") and gemini_key:
        candidates = [preferred_gemini_model] + [
            m for m in LIGHTWEIGHT_GEMINI_MODELS if m != preferred_gemini_model
        ]
        last_err = ""
        for m_name in candidates:
            try:
                log_fn(f"[Track C] Đang gọi Google AI Studio ({m_name})...")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{m_name}:generateContent"
                resp = requests.post(
                    url,
                    headers={"Content-Type": "application/json", "x-goog-api-key": gemini_key},
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 4096},
                    },
                    timeout=35,
                )
                if resp.status_code in (404, 429, 503):
                    last_err = f"Model {m_name} tạm không khả dụng (HTTP {resp.status_code})"
                    continue
                resp.raise_for_status()
                data = resp.json()
                cand = data["candidates"][0]
                parts = cand.get("content", {}).get("parts", [])
                text = "\n".join(p.get("text", "") for p in parts if not p.get("thought") and p.get("text")).strip()
                if not text or (cand.get("finishReason") == "MAX_TOKENS" and len(text) < 400):
                    last_err = f"Model {m_name} trả về nội dung chưa hoàn chỉnh ({cand.get('finishReason')})"
                    continue
                advisory_md = text
                used_engine = f"Google AI Studio ({m_name})"
                break
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
        if not advisory_md:
            fallback_reason = last_err or "Không kết nối được Gemini API"
            log_fn(f"[Track C] Google AI Studio fallback ({fallback_reason}) -> dùng Built-in Expert Engine...")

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
            fallback_reason = f"{type(exc).__name__}: {exc}"
            log_fn(f"[Track C] OpenAI API fallback ({fallback_reason}) -> dùng Built-in Expert Engine...")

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
            fallback_reason = f"{type(exc).__name__}: {exc}"
            log_fn(f"[Track C] Ollama fallback ({fallback_reason}) -> dùng Built-in Expert Engine...")
    elif provider in ("gemini", "auto") and not gemini_key:
        fallback_reason = "Chưa cấu hình GEMINI_API_KEY trong file .env"

    if not advisory_md:
        advisory_md = _synthesize_expert_advisory(audit_report)

    reports_dir = output_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    md_path = reports_dir / "latest_track_c_advisory.md"
    md_path.write_text(advisory_md, encoding="utf-8")

    log_fn(f"[Track C] Đã xuất báo cáo phân tích & khuyến nghị ({used_engine}) tại: {md_path}")
    return {
        "engine_used": used_engine,
        "fallback_reason": fallback_reason,
        "prompt": prompt,
        "advisory_markdown": advisory_md,
        "advisory_path": str(md_path),
    }


def _synthesize_expert_advisory(audit_report: Dict[str, Any]) -> str:
    """Standards-compliant deterministic advisory covering Class 0 (PASS) and all 10 AES vulnerabilities (FAIL)."""
    det = audit_report["track_a_detection"]
    prof = audit_report["server_profile"]
    feat = audit_report["telemetry_features"]
    checklist = audit_report.get("pentest_checklist", [])
    cls_id = int(audit_report.get("rule_detected_class_id", det["consensus_class_id"]))
    cls_name = audit_report.get("rule_detected_class_name", det["consensus_class_name"])
    conf = det["consensus_confidence"] * 100.0
    findings = audit_report.get("findings", [])
    verdict = audit_report.get("pentest_verdict", "PASS" if cls_id == 0 else "FAIL")

    failed_lines = "\n".join(
        f"- ❌ **{c['check_id']} — {c['name']}**: Đo được `{c['metric']}` (Ngưỡng yêu cầu: `{c['threshold']}`)"
        for c in checklist
        if c["status"] == "FAIL"
    )
    if not failed_lines:
        failed_lines = f"- ✅ Toàn bộ {len(checklist)}/{len(checklist)} hạng mục đều đạt ngưỡng."

    header = (
        f"# Báo Cáo Tư Vấn An Ninh Mật Mã & Khuyến Nghị Khắc Phục (Track C)\n\n"
        f"- **Hệ Thống Mục Tiêu**: `{prof.get('system_name', prof.get('name'))}` (`{prof.get('domain', 'Application')}`)\n"
        f"- **Endpoint / Môi Trường**: `{audit_report.get('endpoint')}`\n"
        f"- **Giao Thức & Thuật Toán**: `{prof.get('protocol')}` | `{prof.get('cipher_suite')}`\n"
        f"- **Kết Luận Pentest (luật bằng chứng Track B)**: **`{verdict}`** — `{cls_name}`\n"
        f"- **Model Track A (tham khảo)**: `{det['consensus_class_name']}` ({conf:.2f}%)"
        f"{' — mâu thuẫn với luật, CẦN NGƯỜI KIỂM TRA' if audit_report.get('needs_human_review') else ''}\n\n"
        f"### Findings, Bằng Chứng & CVE Tham Chiếu\n{findings_markdown(findings)}\n"
        f"### Checklist Ngưỡng Đặc Trưng (tham khảo, không dùng để kết luận)\n{failed_lines}\n\n---\n\n"
    )

    if cls_id == 0:
        return header + (
            f"## 1. Xác Nhận Hệ Thống Đạt Chuẩn An Toàn (PASS)\n"
            f"Không probe nào của Track B tìm thấy bằng chứng lỗi trên **{prof.get('system_name', 'Hệ thống')}**. "
            f"Các chỉ số đo được:\n"
            f"- **Độ ngẫu nhiên bản mã (`ciphertext_shannon_entropy`)**: `{feat['ciphertext_shannon_entropy']:.3f} bits/byte` (Gần mức lý tưởng `8.000`).\n"
            f"- **Tỷ lệ trùng lặp khối 16-byte (`ecb_block_collision_rate`)**: `{feat['ecb_block_collision_rate']*100:.2f}%` (Không rò rỉ mẫu khối).\n"
            f"- **Tính duy nhất Nonce (`iv_uniqueness_ratio`)**: `{feat['iv_uniqueness_ratio']*100:.2f}%` với khoảng cách Hamming `{feat['iv_hamming_dist_mean']:.3f}` (Chuẩn CSPRNG).\n"
            f"- **Kiểm định kênh kề thời gian TVLA (`tvla_welch_t_stat`)**: `|t| = {feat['tvla_welch_t_stat']:.2f} <= 4.5` (Thực thi Constant-Time).\n"
            f"- **Xác thực toàn vẹn AEAD & KDF**: `auth_tag_bit_length_norm = {feat['auth_tag_bit_length_norm']:.2f}` (Tag 128-bit), `tag_forgery_acceptance_rate = {feat['tag_forgery_acceptance_rate']*100:.1f}%`, `key_derivation_entropy_score = {feat['key_derivation_entropy_score']:.2f}`.\n\n"
            f"## 2. Khuyến Nghị Duy Trì Bảo Mật (Defense-in-Depth)\n"
            f"1. **Xoay khóa định kỳ (Key Rotation)**: Với AES-GCM dùng Random 96-bit Nonce, bắt buộc xoay khóa DEK trước $2^{{32}}$ bản ghi/thông điệp theo khuyến cáo của NIST SP 800-38D.\n"
            f"2. **Gắn ngữ cảnh vào AAD (Associated Authenticated Data)**: Luôn truyền metadata định danh (`tenant_id`, `row_id`, `api_version`) vào tham số `aad` để chống tấn công đánh tráo bản mã giữa các ngữ cảnh (Cross-Context Replay).\n"
            f"3. **Giám sát trong CI/CD**: Tích hợp pipeline kiểm thử Wycheproof & Track B Pentest vào quy trình deploy để phát hiện sớm cấu hình suy giảm.\n"
        )

    if cls_id == 1:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #1: AES-ECB Pattern Leakage (CWE-327)\n"
            f"- **Chỉ số vi phạm**: `ecb_block_collision_rate = {feat['ecb_block_collision_rate']*100:.2f}%` (ngưỡng an toàn `<= 5%`), `iv_uniqueness_ratio = {feat['iv_uniqueness_ratio']*100:.1f}%`.\n"
            f"- **Cơ chế toán học**: Chế độ Electronic Codebook (ECB) mã hóa từng khối 128-bit độc lập $C_i = E_K(P_i)$ không dùng IV. Khi dữ liệu trong `{prof.get('domain', 'hệ thống')}` có header hoặc khối lặp lại ($P_i = P_j$), các khối mã tương ứng trùng khít nhau ($C_i = C_j$), làm lộ cấu trúc dữ liệu nhạy cảm và cho phép hoán vị/chèn lại khối mã.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **7.5 (HIGH)** | **CWE-327** | Vi phạm **NIST SP 800-38A §5.1** & **OWASP A04:2025 (A02:2021 cũ)**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- **Hành động bắt buộc**: Loại bỏ hoàn toàn `modes.ECB()`, chuyển sang **AES-256-GCM (AEAD)** kèm 96-bit CSPRNG Nonce và AAD.\n\n"
            f"```python\n"
            f"# [BEFORE - FAIL CWE-327]\n"
            f"# cipher = Cipher(algorithms.AES(key), modes.ECB())\n\n"
            f"# [AFTER - PASS NIST SP 800-38D]\n"
            f"import os\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def encrypt_record_secure(key_32b: bytes, plaintext: bytes, context_aad: bytes) -> tuple[bytes, bytes]:\n"
            f"    nonce = os.urandom(12)\n"
            f"    ct_with_tag = AESGCM(key_32b).encrypt(nonce, plaintext, context_aad)\n"
            f"    return nonce, ct_with_tag\n"
            f"```\n"
        )

    if cls_id == 2:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #2: AES-CBC Static / All-Zero IV (CWE-329 / CWE-1204)\n"
            f"- **Chỉ số vi phạm**: `iv_uniqueness_ratio = {feat['iv_uniqueness_ratio']*100:.2f}%`, `iv_zero_byte_ratio = {feat['iv_zero_byte_ratio']*100:.2f}%`.\n"
            f"- **Cơ chế toán học**: Trong AES-CBC, khối đầu tiên là $C_1 = E_K(P_1 \\oplus IV)$. Khi $IV$ cố định (hoặc toàn `0x00`), hai bản ghi có cùng tiền tố (ví dụ cột dữ liệu chẩn đoán bệnh, mức lương hoặc prefix JSON) sẽ tạo ra khối mã $C_1$ giống hệt nhau, cho phép kẻ tấn công đối chiếu và suy luận nội dung bí mật.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **7.4 (HIGH)** | **CWE-329 / CWE-1204** | Vi phạm **NIST SP 800-38A Appendix C**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Sinh mới một Nonce/IV ngẫu nhiên từ CSPRNG (`os.urandom`) cho từng bản ghi và nâng cấp lên **AES-256-GCM** để bảo đảm cả tính bí mật lẫn toàn vẹn.\n\n"
            f"```python\n"
            f"# [BEFORE - FAIL CWE-329/1204]\n"
            f"# STATIC_IV = b'\\x00' * 16\n"
            f"# cipher = Cipher(algorithms.AES(db_key), modes.CBC(STATIC_IV))\n\n"
            f"# [AFTER - PASS AES-256-GCM UNIQUE NONCE]\n"
            f"import os\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def encrypt_db_field_secure(dek_32b: bytes, value: bytes, row_id: str) -> bytes:\n"
            f"    nonce = os.urandom(12)\n"
            f"    ct = AESGCM(dek_32b).encrypt(nonce, value, aad=f'row:{{row_id}}'.encode())\n"
            f"    return nonce + ct\n"
            f"```\n"
        )

    if cls_id == 3:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #3: AES-CBC Predictable Sequential IV (CWE-329 / BEAST)\n"
            f"- **Chỉ số vi phạm**: `iv_sequential_autocorr = {feat['iv_sequential_autocorr']:.4f}` (ngưỡng `< 0.65`), `iv_hamming_dist_mean = {feat['iv_hamming_dist_mean']:.4f}` (chuẩn ngẫu nhiên `~0.50`).\n"
            f"- **Cơ chế toán học**: IV tăng tuần tự ($IV_{{k+1}} = IV_k + \\Delta$) khiến kẻ tấn công đoán trước được $IV_{{k+1}}$ và tiến hành tấn công Chosen-Plaintext (BEAST - CVE-2011-3389): chọn $P' = P_{{guess}} \\oplus IV_{{old}} \\oplus IV_{{k+1}}$ để kiểm tra $C_1' == C_1$.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **7.4 (HIGH)** | **CWE-329** | Vi phạm **NIST SP 800-38A Appendix C**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Thay cơ chế bộ đếm IV bằng `os.urandom(12)` kết hợp **AES-256-GCM** (hoặc `os.urandom(16)` + Encrypt-then-MAC nếu bắt buộc giữ CBC).\n\n"
            f"```python\n"
            f"# [BEFORE - FAIL CWE-329]\n"
            f"# iv = (base_iv_int + msg_seq).to_bytes(16, 'big')\n\n"
            f"# [AFTER - PASS CSPRNG NONCE + AEAD]\n"
            f"import os\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def encrypt_message_secure(bus_key: bytes, payload: bytes, msg_id: bytes) -> tuple[bytes, bytes]:\n"
            f"    nonce = os.urandom(12)\n"
            f"    return nonce, AESGCM(bus_key).encrypt(nonce, payload, aad=msg_id)\n"
            f"```\n"
        )

    if cls_id == 4:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #4: AES-CBC PKCS#7 Padding Oracle (CWE-209 / POODLE)\n"
            f"- **Chỉ số vi phạm**: `padding_oracle_error_leak_rate = {feat['padding_oracle_error_leak_rate']*100:.1f}%` (ngưỡng an toàn `<= 15%`).\n"
            f"- **Cơ chế toán học**: Server trả về mã lỗi khác biệt khi giải mã gặp lỗi PKCS#7 Padding so với lỗi xác thực/payload. Kẻ tấn công thay đổi từng byte ở khối trước $C_{{i-1}}'$ và quan sát phản hồi để khôi phục toàn bộ bản rõ $P_i = D_K(C_i) \\oplus C_{{i-1}}$ chỉ sau $\\approx 128 \\times \\text{{len}}(P)$ truy vấn.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **8.6 (HIGH)** | **CWE-209 / CWE-310** | Tham chiếu CVE-2014-3566 (POODLE), CVE-2016-2107.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Không bao giờ trả lỗi phân biệt Padding vs MAC; chuyển sang **AES-256-GCM** hoặc kiểm tra HMAC ở chế độ Constant-Time **trước khi giải mã (Encrypt-then-MAC)**.\n\n"
            f"```python\n"
            f"# [BEFORE - FAIL CWE-209]\n"
            f"# except ValueError: return {{'error': 'INVALID_PADDING'}}\n\n"
            f"# [AFTER - PASS AEAD UNIFORM ERROR]\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def decrypt_token_secure(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:\n"
            f"    try:\n"
            f"        return AESGCM(key).decrypt(nonce, ct, aad)\n"
            f"    except Exception:\n"
            f"        raise ValueError('AUTHENTICATION_FAILED')  # Thong bao loi dong nhat\n"
            f"```\n"
        )

    if cls_id == 5:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #5: AES-CBC Timing Side-Channel (CWE-385 / Lucky13)\n"
            f"- **Chỉ số vi phạm**: `tvla_welch_t_stat = {feat['tvla_welch_t_stat']:.2f}` (vượt xa ngưỡng an toàn `|t| <= 4.5`), `padding_error_timing_delta_us = {feat['padding_error_timing_delta_us']:.2f} µs`.\n"
            f"- **Cơ chế toán học**: Mô hình MAC-then-Encrypt thoát sớm khi PKCS#7 Padding sai hoặc thời gian băm HMAC phụ thuộc độ dài bản rõ. Dù thông báo lỗi giống nhau, độ trễ khác biệt hàng chục micro-giây vẫn tạo thành Timing Padding Oracle.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **7.4 (HIGH)** | **CWE-385 / CWE-203** | CVE-2013-0169 (Lucky13) | Vi phạm **NIST SP 800-52r2** & **RFC 7366**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Loại bỏ MAC-then-Encrypt; chuyển sang **AES-256-GCM** hoặc **Encrypt-then-MAC** dùng `hmac.compare_digest` kiểm tra MAC trên ciphertext trước khi chạm tới bước giải mã.\n\n"
            f"```python\n"
            f"# [AFTER - PASS CONSTANT-TIME ENCRYPT-THEN-MAC]\n"
            f"import hmac, hashlib\n\n"
            f"def verify_then_decrypt_etm(enc_key: bytes, mac_key: bytes, iv: bytes, ct: bytes, tag: bytes) -> bytes:\n"
            f"    expected = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()\n"
            f"    if not hmac.compare_digest(expected, tag):\n"
            f"        raise ValueError('BAD_RECORD_MAC')\n"
            f"    return cbc_decrypt_and_unpad(enc_key, iv, ct)\n"
            f"```\n"
        )

    if cls_id == 6:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #6: AES-GCM Nonce Reuse / Forbidden Attack (CWE-323)\n"
            f"- **Chỉ số vi phạm**: `iv_uniqueness_ratio = {feat['iv_uniqueness_ratio']*100:.2f}%` (bắt buộc `100%`), `keystream_xor_leak_score = {feat['keystream_xor_leak_score']:.3f}`.\n"
            f"- **Cơ chế toán học**: Khi 2 bản tin dùng chung `(Key, Nonce)` trong AES-GCM:\n"
            f"  1. **Mất bí mật**: $C_1 \\oplus C_2 = P_1 \\oplus P_2$ (Two-Time Pad).\n"
            f"  2. **Mất toàn vẹn (Forbidden Attack)**: $T_1 \\oplus T_2 = \\sum (C_{{1,i}} \\oplus C_{{2,i}}) \\cdot H^i$ trên $GF(2^{{128}})$ cho phép giải tìm khóa xác thực GHASH $H$ và giả mạo bất kỳ gói tin nào.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **9.1 (CRITICAL)** | **CWE-323** | Vi phạm **NIST SP 800-38D §8**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Sinh Nonce bằng bộ đếm 64-bit đơn điệu kết hợp Static IV (`iv_base ^ seq_num`) hoặc chuyển sang **AES-GCM-SIV (RFC 8452)** chống tái sử dụng Nonce.\n\n"
            f"```python\n"
            f"# [AFTER - PASS MONOTONIC NONCE + KEY ROTATION]\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"class SafeGCMSender:\n"
            f"    def __init__(self, key: bytes, salt_4b: bytes):\n"
            f"        self.aesgcm = AESGCM(key)\n"
            f"        self.salt = salt_4b\n"
            f"        self.counter = 0\n\n"
            f"    def encrypt(self, pt: bytes, aad: bytes) -> tuple[bytes, bytes]:\n"
            f"        if self.counter >= (1 << 32):\n"
            f"            raise RuntimeError('Key rotation required')\n"
            f"        nonce = self.salt + self.counter.to_bytes(8, 'big')\n"
            f"        self.counter += 1\n"
            f"        return nonce, self.aesgcm.encrypt(nonce, pt, aad)\n"
            f"```\n"
        )

    if cls_id == 7:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #7: AES-CTR Counter Reset / Keystream Reuse (CWE-323)\n"
            f"- **Chỉ số vi phạm**: `keystream_xor_leak_score = {feat['keystream_xor_leak_score']:.3f}`, `ciphertext_malleability_score = {feat['ciphertext_malleability_score']:.2f}`, `iv_uniqueness_ratio = {feat['iv_uniqueness_ratio']*100:.2f}%`.\n"
            f"- **Cơ chế toán học**: AES-CTR hoạt động như stream cipher $C = P \\oplus E_K(\\text{{Nonce}} \\parallel \\text{{Ctr}})$. Khi thiết bị reboot/ngủ đông và reset Counter về giá trị cũ, keystream bị lặp lại hoàn toàn ($C_1 \\oplus C_2 = P_1 \\oplus P_2$), đồng thời CTR không có MAC nên dễ bị Bit-Flipping.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **8.8 (HIGH)** | **CWE-323 / CWE-330** | Tham chiếu CVE-2017-13077 (KRACK) | **NIST SP 800-38A Appendix B**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Nâng cấp firmware sang **AES-GCM** (hoặc **ChaCha20-Poly1305**) với Nonce lưu bền vững trong NVRAM/flash hoặc sinh mới từ TRNG phần cứng mỗi phiên.\n\n"
            f"```python\n"
            f"# [AFTER - PASS TRNG NONCE + AEAD]\n"
            f"import os\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def encrypt_iot_frame(device_key: bytes, frame: bytes, dev_id: bytes) -> tuple[bytes, bytes]:\n"
            f"    nonce = os.urandom(12)  # Tu TRNG phan cung, khong reset trung lap\n"
            f"    return nonce, AESGCM(device_key).encrypt(nonce, frame, aad=dev_id)\n"
            f"```\n"
        )

    if cls_id == 8:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #8: AES-GCM Truncated Authentication Tag (CWE-347)\n"
            f"- **Chỉ số vi phạm**: `auth_tag_bit_length_norm = {feat['auth_tag_bit_length_norm']:.3f}` (tương đương Tag ngắn `~{int(round(feat['auth_tag_bit_length_norm']*128))} bit`, chuẩn bắt buộc `>= 96–128 bit`), `tag_forgery_acceptance_rate = {feat['tag_forgery_acceptance_rate']*100:.1f}%`.\n"
            f"- **Cơ chế toán học**: Cắt ngắn GHASH Tag xuống $t \\in \\{{16, 32\\}}$ bit khiến xác suất giả mạo thành công tăng vọt lên $2^{{-t}}$ (chỉ ~65,536 lần thử với Tag 16-bit) và tạo điều kiện tấn công khôi phục khóa xác thực $H$ qua các lần thử Tag Forgery.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **8.2 (HIGH)** | **CWE-347** | Tham chiếu CVE-2020-13777 | Vi phạm **NIST SP 800-38D §5.2.1.2**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Giữ nguyên **Authentication Tag đủ 128-bit (16 bytes)** mặc định của `AESGCM` và tuyệt đối không cắt ngắn hoặc tự kiểm tra tag theo độ dài biến thiên.\n\n"
            f"```python\n"
            f"# [BEFORE - FAIL CWE-347]\n"
            f"# short_tag = full_ct[-16:-14]  # Chi con 16-bit!\n\n"
            f"# [AFTER - PASS FULL 128-BIT TAG]\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def verify_license_secure(drm_key: bytes, nonce: bytes, ct_with_16b_tag: bytes) -> bytes:\n"
            f"    if len(ct_with_16b_tag) < 16:\n"
            f"        raise ValueError('INVALID_TAG_LENGTH')\n"
            f"    return AESGCM(drm_key).decrypt(nonce, ct_with_16b_tag, aad=b'DRM-V2')\n"
            f"```\n"
        )

    if cls_id == 9:
        return header + (
            f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #9: Weak KDF / Unsalted Password Key (CWE-326 / CWE-916)\n"
            f"- **Chỉ số vi phạm**: `key_derivation_entropy_score = {feat['key_derivation_entropy_score']:.3f}` (ngưỡng an toàn `>= 0.70`).\n"
            f"- **Cơ chế toán học**: Khóa AES được dẫn xuất bằng `MD5(password)` hoặc zero-padding trực tiếp từ chuỗi mật khẩu người dùng, không có Salt ngẫu nhiên và không có hệ số lặp KDF chậm. Không gian khóa giảm từ $2^{{128}}$ xuống còn vài triệu mật khẩu phổ biến, dễ dàng bị brute-force GPU hoặc Rainbow Table.\n\n"
            f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
            f"- **CVSS v3.1**: **8.1 (HIGH)** | **CWE-326 / CWE-916 / CWE-321** | Vi phạm **NIST SP 800-132** & **OWASP A04:2025 (A02:2021 cũ)**.\n\n"
            f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
            f"- Thay bằng **Argon2id** hoặc **PBKDF2-HMAC-SHA256** với tối thiểu **600,000 vòng lặp** và **Salt ngẫu nhiên 128-bit** lưu kèm mỗi file/bản ghi.\n\n"
            f"```python\n"
            f"# [BEFORE - FAIL CWE-326/916]\n"
            f"# weak_key = hashlib.md5(password.encode()).digest()\n\n"
            f"# [AFTER - PASS NIST SP 800-132 PBKDF2-HMAC-SHA256]\n"
            f"import os, hashlib\n"
            f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
            f"def encrypt_backup_secure(password: str, data: bytes) -> dict:\n"
            f"    salt = os.urandom(16)\n"
            f"    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 600_000, dklen=32)\n"
            f"    nonce = os.urandom(12)\n"
            f"    ct = AESGCM(key).encrypt(nonce, data, aad=b'BACKUP-V2')\n"
            f"    return {{'salt': salt, 'nonce': nonce, 'ct': ct}}\n"
            f"```\n"
        )

    # Class 10: Unauthenticated AES-CBC Ciphertext Malleability (Bit-Flipping)
    return header + (
        f"## 1. Tại Sao Pentest FAIL — Lỗ Hổng #10: Unauthenticated AES-CBC Bit-Flipping (CWE-353)\n"
        f"- **Chỉ số vi phạm**: `ciphertext_malleability_score = {feat['ciphertext_malleability_score']:.3f}` (ngưỡng `<= 0.25`), `aead_mode_flag = {feat['aead_mode_flag']}`, `auth_tag_bit_length_norm = {feat['auth_tag_bit_length_norm']:.2f}`.\n"
        f"- **Cơ chế toán học**: AES-CBC chỉ mã hóa mà không xác thực tính toàn vẹn. Trong phép giải mã $P_i = D_K(C_i) \\oplus C_{{i-1}}$, nếu kẻ tấn công sửa $C_{{i-1}}' = C_{{i-1}} \\oplus \\Delta$ (hoặc sửa $IV' = IV \\oplus \\Delta$), khối bản rõ $P_i$ bị biến đổi chính xác thành $P_i' = P_i \\oplus \\Delta$ (ví dụ lật `role=user` thành `role=admn`) mà ứng dụng không phát hiện giả mạo.\n\n"
        f"## 2. Mức Độ Nghiêm Trọng & Tiêu Chuẩn\n"
        f"- **CVSS v3.1**: **8.0 (HIGH)** | **CWE-353 / CWE-345** | Vi phạm **NIST SP 800-38D** & **OWASP A04:2025 (A02:2021 cũ)**.\n\n"
        f"## 3. Khuyến Nghị Sửa Chữa & Bản Vá Code\n"
        f"- Bắt buộc dùng **AEAD (`AESGCM`)** để mọi hành vi sửa đổi dù chỉ 1 bit trên ciphertext/nonce/AAD đều bị từ chối với lỗi xác thực Tag.\n\n"
        f"```python\n"
        f"# [BEFORE - FAIL CWE-353]\n"
        f"# ct = Cipher(algorithms.AES(app_key), modes.CBC(iv)).encryptor().update(padded_role)\n\n"
        f"# [AFTER - PASS AEAD INTEGRITY PROTECTION]\n"
        f"import os\n"
        f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
        f"def seal_role_cookie(app_key_32b: bytes, role_json: bytes) -> tuple[bytes, bytes]:\n"
        f"    nonce = os.urandom(12)\n"
        f"    return nonce, AESGCM(app_key_32b).encrypt(nonce, role_json, aad=b'auth-cookie-v2')\n"
        f"```\n"
    )
