# NT2205_NT219 — Cryptography Exercise and Project

Kho lưu trữ bài tập thực hành hàng tuần và đồ án môn học Mật mã học (**NT2205 / NT219**) — Trường Đại học Công nghệ Thông tin, ĐHQG-HCM (**UIT - VNUHCM**).

- **Nhóm thực hiện:** Võ Anh Kiệt (MSHV: `26848109`), Trần Đặng Hồng Loan (MSHV: `250202010`)

---

## 📁 Cấu Trúc Thư Mục

- **[`project_code/`](project_code/)**: Đồ án chính (Topic 02) — **kiểm tra triển khai AES theo kiểu hộp đen**:
  sinh input → gửi vào service → kiểm tra phản hồi, kết luận PASS/FAIL theo bằng chứng, gắn CWE và CVE thật
  theo **OWASP A04:2025 Cryptographic Failures** (A02:2021 cũ).
  - **Track B (`track_b_pentest/`)**: service AES hộp đen trên 127.0.0.1, 10 probe (ECB, IV/nonce, keystream reuse,
    sửa bit, tag cắt ngắn, padding oracle, timing TVLA, KDF yếu, test kiểu Wycheproof), kiểm tra implementation bằng
    NIST CAVP và Wycheproof.
  - **Dataset CVE (`data/cve/`)**: CVE trên NVD thuộc 32 CWE của A04:2025, ánh xạ 10 lớp lỗi → CWE → CVE có link.
  - **Track A (`track_a_cryptanalysis/`)**: cài đặt S-AES, đối chiếu với ví dụ mẫu của Musa et al. (2003).
    Thử dùng mạng nơ-ron đoán bit khóa từ cặp bản rõ – bản mã, khóa ở tập kiểm tra không có trong tập huấn luyện.
    Kết quả được so với mô hình tuyến tính, với lần chạy trộn nhãn ngẫu nhiên và với vét cạn 2^16 khóa.
  - **Bộ phân loại ML/DL (`track_a_ml_dl/`)**: 6 mô hình học máy (tham khảo) phân loại lỗi AES từ đặc trưng
    đo trên phản hồi của service, có mô hình cơ sở và tập dữ liệu ngoài phân phối (OOD).
  - **Track C (`track_c_llm_advisor/`)**: giải thích finding và đề xuất bản vá, chỉ trích CVE đã kiểm tra.
  - Tài liệu: [`project_code/README.md`](project_code/README.md); số liệu kèm nguồn:
    [`project_code/docs/SLIDE_NUMBERS.md`](project_code/docs/SLIDE_NUMBERS.md).

- **[`weeky_task/`](weeky_task/)**: Mã nguồn các bài tập thực hành từ Tuần 2 đến Tuần 10 (Mật mã cổ điển, RC4/Chaotic Stream, AES/Finite Field, RSA/ElGamal/FFDHE/ECC Cryptanalysis, SHA/HMAC, PQC Signatures).
- **[`weekly_report/`](weekly_report/)**: Các báo cáo tiến độ và bài nộp theo từng tuần.

---

## 🚀 Chạy Đồ Án Chính (`project_code`)

```bash
pip install -r project_code/requirements.txt
cd project_code
python cli.py all          # train -> pentest 14 target -> Track C (dataset đo thật có sẵn)
python -m pytest -q tests  # kiểm thử
streamlit run app.py       # giao diện web
```

Track C chỉ gọi Gemini khi bạn tự tạo `project_code/.env` (xem `.env.example`); không có thì chạy offline.

---

## ⚖️ Giấy Phép (License)

Dự án được phân phối dưới giấy phép trong tệp [`LICENSE`](LICENSE).
