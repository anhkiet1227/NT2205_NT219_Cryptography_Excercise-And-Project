# NT2205 / NT219 — Kiểm tra triển khai AES theo kiểu hộp đen, gắn CWE/CVE theo OWASP A04:2025

- **Môn học:** Mật mã học (`NT2205` / `NT219`), Trường ĐH Công nghệ Thông tin — ĐHQG TP.HCM
- **Giảng viên:** TS. Nguyễn Ngọc Tự
- **Nhóm:** Võ Anh Kiệt (MSHV `26848109`), Trần Đặng Hồng Loan (MSHV `250202010`)
- **Phân công:** Kiệt — Track A (dataset, 6 model ML/DL), Track C, giao diện Streamlit ban đầu.
  Loan — Track B (service hộp đen, bộ probe, luật bằng chứng), dataset CVE, dataset đo thật, phần đánh giá
  và thí nghiệm S-AES (Track A phân tích mật mã).

## Bài toán

Cho một service mã hóa bằng AES mà ta chỉ gọi được qua API công khai (encrypt/decrypt), làm sao biết
service đó triển khai đúng hay dính lỗi thuộc nhóm **OWASP A04:2025 Cryptographic Failures** (A02:2021 cũ)?

Cách làm: **sinh input → gửi vào service → kiểm tra phản hồi**. Mỗi lỗi tìm được phải có bằng chứng
(request/response cụ thể), có CWE, và có CVE thật cùng loại đã đối chiếu trên NVD.

## Kiến trúc

| Phần | Thư mục | Vai trò |
|---|---|---|
| Service hộp đen | `track_b_pentest/blackbox_service.py` | Service AES thật trên 127.0.0.1, 11 loại hành vi (1 an toàn + 10 lỗi). Không gửi profile hay tên lỗi cho bên kiểm tra. |
| Track B — probe | `track_b_pentest/probes.py` | 10 probe P0–P9: ECB, IV/nonce, keystream reuse, sửa bit, tag cắt ngắn + giả mạo, padding oracle (khôi phục 1 byte), timing (TVLA/Welch t), từ điển KDF, test kiểu Wycheproof. Kết luận PASS / CONDITIONAL / FAIL theo luật bằng chứng. |
| Kiểm tra implementation | `track_b_pentest/conformance.py` | Chạy NIST CAVP KAT và Wycheproof qua lõi AES của service. |
| Dataset CVE | `data/cve/` | CVE trên NVD thuộc 32 CWE của A04:2025, ánh xạ 10 lớp lỗi → CWE → CVE có link. |
| Track A — phân tích mật mã | `track_a_cryptanalysis/` | S-AES (kiểm bằng ví dụ của Musa et al. 2003) và thí nghiệm neural network dự đoán bit khóa: split theo khóa, đối chứng nhãn xáo trộn, baseline tuyến tính và vét cạn 2^16 khóa. |
| Bộ phân loại tham khảo | `track_a_ml_dl/` | Dataset đo từ 2.660 service hộp đen, 6 model ML/DL, baseline, OOD. Model chỉ để tham khảo (tên thư mục giữ từ bản giữa kỳ). |
| Track C — advisor | `track_c_llm_advisor/` | Giải thích finding, đề xuất bản vá; chỉ trích CVE trong danh sách đã kiểm tra. Không có API key thì dùng engine offline. |
| Giao diện | `app.py`, `cli.py` | Streamlit (5 tab) và dòng lệnh thống nhất (`build-data`, `train`, `audit`, `advise`, `all`, `gui`). |

Giao diện Streamlit (`streamlit run app.py`) gồm 5 tab: **Dataset & 10 Lỗ Hổng AES**, **Bộ Phân Loại ML/DL (Tham Khảo)**, **Track A: Phân Tích Mật Mã S-AES**, **Track B: Pentest Hệ Thống (PASS & FAIL)** (gồm 14 target và phòng lab tương tác), và **Track C: LLM Security Advisor (.env)**.

Vì sao kết luận lấy từ luật mà không lấy từ model: trên biến thể service chưa gặp khi train (tập OOD),
luật vẫn đúng khoảng 98% còn model giảm xuống 80–92%. Khi model và luật mâu thuẫn, báo cáo ghi "cần người kiểm tra".

## 10 lớp lỗi

| Lớp | Lỗi | CWE |
|---|---|---|
| 0 | AES-GCM chuẩn (an toàn) | – |
| 1 | AES-ECB lộ mẫu khối | CWE-327 |
| 2 | CBC với IV tĩnh / toàn 0 | CWE-329, CWE-1204 |
| 3 | CBC với IV tuần tự, đoán được | CWE-329 |
| 4 | Padding oracle (lỗi khác nhau) | CWE-209, CWE-203 |
| 5 | Rò rỉ thời gian kiểu Lucky13 | CWE-208, CWE-385 |
| 6 | Dùng lại nonce GCM | CWE-323 |
| 7 | Dùng lại keystream CTR | CWE-323 |
| 8 | Chấp nhận tag GCM ngắn / bị cắt | CWE-347, CWE-354 |
| 9 | Khóa dẫn xuất yếu từ mật khẩu | CWE-916, CWE-321, CWE-326 |
| 10 | CBC không xác thực (sửa bit) | CWE-353, CWE-345 |

CVE cho từng lớp (có link NVD): `data/cve/aes_class_cve_mapping.json`.

## Kết quả

Không ghi số ở đây để tránh lệch với lần chạy mới nhất. Mọi con số cùng file nguồn nằm trong
[`docs/SLIDE_NUMBERS.md`](docs/SLIDE_NUMBERS.md), sinh tự động bằng `python docs/make_slide_numbers.py`.
Nguồn dữ liệu, commit ghim, SHA-256 và license: [`docs/DATA_SOURCES.md`](docs/DATA_SOURCES.md).

## Cài đặt và chạy

```bash
pip install -r project_code/requirements.txt
cd project_code

python cli.py all              # train lại -> pentest 14 target -> Track C (dùng dataset đo sẵn)
python cli.py all --rebuild    # đo lại dataset trước (khoảng 6 phút)
python -m pytest -q tests      # kiểm thử

streamlit run app.py           # giao diện web
```

Từng bước riêng:

```bash
python -m track_a_ml_dl.measured_dataset                 # đo dataset từ service hộp đen
python cli.py train                                      # train 6 model (mặc định --dataset measured)
python -m track_a_ml_dl.baselines                        # baseline, nhãn xáo trộn, ablation, OOD
python cli.py audit --profile all                        # pentest 14 target
python cli.py advise --provider auto                   # Track C: auto | gemini | openai | ollama | expert_kb
python track_b_pentest/run_probe_matrix.py --per-class 20 --multi 10 --seed 2026   # luật trên biến thể ngẫu nhiên
python track_b_pentest/conformance.py                    # NIST CAVP + Wycheproof
python -m track_a_cryptanalysis.saes_experiment --quick  # Track A: S-AES bản chạy thử nhanh
python -m track_a_cryptanalysis.saes_experiment          # Track A: S-AES đầy đủ (mặc định --seeds 11 22 33)
python data/cve/fetch_nvd_cves.py --offline              # dựng lại dataset CVE từ cache
python data/cve/build_class_mapping.py                   # ánh xạ lớp -> CVE
python docs/make_slide_numbers.py                        # sinh lại docs/SLIDE_NUMBERS.md
```

Track C có thể gọi Gemini nếu bạn tự tạo `project_code/.env` từ `.env.example` và điền `GEMINI_API_KEY`.
Không có key thì Track C dùng engine offline; `.env` đã nằm trong `.gitignore`.

Môi trường đã kiểm tra: Python 3.12, Intel macOS (torch 2.2.2 nên cần `numpy<2`, `scipy<1.14`,
`scikit-learn<1.6`, `pandas<2.3`, `pyarrow<18`). Trên Windows/Linux với torch mới thì dùng thẳng `requirements.txt`.

Dataset giả lập cũ (`python cli.py build-data --dataset synthetic`) vẫn giữ để đối chiếu, nhưng không dùng
cho kết quả: đặc trưng của nó được gán theo nhãn lớp nên model đạt gần 100% mà không học được gì thật.

## Giới hạn

- Service là service lab do nhóm viết, lỗi cài sẵn; chỉ kiểm tra trên 127.0.0.1, chưa thử trên hệ thống thật.
- Lớp KDF yếu chỉ bắt được khi mật khẩu nằm trong từ điển của auditor.
- Kết quả timing phụ thuộc máy và tải; ngưỡng TVLA 4.5 cố định từ trước, không chỉnh theo kết quả.

## Cấu trúc thư mục

```text
project_code/
├── app.py, cli.py
├── track_a_ml_dl/      dataset_builder.py (catalog, đặc trưng), measured_dataset.py, trainer_evaluator.py, baselines.py, models_dl.py
├── track_b_pentest/    blackbox_service.py, probes.py, pentest_aes_server_and_auditor.py, conformance.py, cve_refs.py, run_probe_matrix.py
├── track_c_llm_advisor/llm_security_advisor.py
├── data/
│   ├── cve/            script NVD, cache thô, CSV, thống kê, ánh xạ lớp -> CVE
│   ├── raw/            Wycheproof JSON, NIST CAVP KAT_AES.zip
│   └── processed/      measured/ (dataset đo thật + log mẫu), file giả lập cũ
├── outputs/            saved_models/, charts/, reports/ (audit, evidence log, baseline, probe matrix, conformance)
├── docs/               DATA_SOURCES.md, SLIDE_NUMBERS.md, make_slide_numbers.py
└── tests/              9 file kiểm thử (50 test), gồm test_app_smoke.py kiểm tra render Streamlit
```

## Ghi nguồn

This product uses the NVD API but is not endorsed or certified by the NVD.
