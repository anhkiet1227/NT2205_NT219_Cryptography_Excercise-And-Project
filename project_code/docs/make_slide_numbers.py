"""
Generate docs/SLIDE_NUMBERS.md from the result files of the latest runs.

Every number in the output is read from a file in the repo and printed with that file's
path, so slides can quote it and anyone can check it. Nothing is typed by hand.
Usage (from project_code/): python docs/make_slide_numbers.py
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def pct(x) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


def ci(c) -> str:
    return "-" if not c else f"[{100 * c[0]:.1f}–{100 * c[1]:.1f}]"


def main() -> str:
    L = ["# Số liệu cho slide và báo cáo", "",
         "File này sinh tự động bằng `python docs/make_slide_numbers.py` (chạy trong `project_code/`).",
         "Mỗi mục ghi file nguồn; muốn đổi số thì chạy lại thí nghiệm rồi sinh lại file này, không sửa tay.", ""]

    # 1. CVE dataset
    st = load("data/cve/cve_stats.json")
    ow = load("data/cve/owasp_a04_2025_cwes.json")
    L += ["## 1. Dataset CVE theo OWASP A04:2025", "", "Nguồn: `data/cve/cve_stats.json`, `data/cve/owasp_a04_2025_cwes.json`", "",
          f"- Số CWE ánh xạ vào A04:2025: {len(ow['cwes'])} (OWASP ghi {ow['owasp_reported']['total_cves']:,} CVE)",
          f"- CVE trên NVD thuộc các CWE đó: {st['a04_all']['total']:,} (tải {st['generated_at'][:10]})",
          f"- Trong đó liên quan AES/IV/nonce/KDF: {st['a04_aes_related']['total']:,}",
          "- CWE nhiều CVE nhất: " + ", ".join(f"{k} ({v})" for k, v in list(st["a04_all"]["by_a04_cwe"].items())[:5]),
          "- Mức CVSS: " + ", ".join(f"{k} {v}" for k, v in st["a04_all"]["by_severity"].items()), ""]
    mp = load("data/cve/aes_class_cve_mapping.json")
    L += ["Ánh xạ lớp lỗi → CVE (nguồn: `data/cve/aes_class_cve_mapping.json`):", "", "| Lớp | CWE | CVE (NVD) |", "|---|---|---|"]
    for c in mp["classes"][1:]:
        L.append(f"| {c['class_id']} {c['name']} | {', '.join(c['cwe_primary'])} | " +
                 ", ".join(f"[{e['cve_id']}]({e['link']})" for e in c["cves"]) + " |")
    L.append("")

    # 2. Conformance
    cf = load("outputs/reports/conformance_results.json")
    k = cf["nist_cavp_kat_aes"]
    L += ["## 2. Kiểm tra implementation AES bằng vector chuẩn", "", "Nguồn: `outputs/reports/conformance_results.json`", "",
          f"- NIST CAVP KAT_AES (ECB+CBC): {k['passed']}/{k['total']}"]
    for key, label in (("wycheproof_aes_gcm", "Wycheproof AES-GCM"), ("wycheproof_aes_cbc_pkcs5", "Wycheproof AES-CBC-PKCS5")):
        for v, r in cf[key]["variants"].items():
            L.append(f"- {label}, {v}: valid {r['valid_ok']}/{r['valid_total']}, invalid bị từ chối "
                     f"{r['invalid_rejected']}/{r['invalid_total']}, bỏ qua {r['skipped_unsupported']}")
    L += [f"- Ý nghĩa: {cf['interpretation']}", ""]

    # 3. Probe matrix
    pm = load("outputs/reports/probe_matrix.json")
    L += ["## 3. Luật bằng chứng trên biến thể service ngẫu nhiên (probe matrix)", "",
          "Nguồn: `outputs/reports/probe_matrix.json` (chi tiết: `probe_matrix.md`)", "",
          f"- Lệnh: `{pm['command']}`, {len(pm['rows'])} service, {pm['total_requests']:,} request, {pm['elapsed_s']} s",
          f"- PASS/FAIL đúng: {pct(pm['pass_fail_accuracy'])}; lớp chính đúng: {pct(pm['primary_class_accuracy'])}",
          f"- Báo nhầm trên service an toàn: {pct(pm['false_positive_rate_secure'])}; bỏ sót service có lỗi: "
          f"{pct(pm['false_negative_rate_vulnerable'])}",
          f"- Service hai lỗi: {json.dumps(pm['multi_bug'], ensure_ascii=False)}"]
    L.append("")

    # 4. 14 named targets
    au = load("outputs/reports/all_profiles_audit_summary.json")
    n = au["total_profiles_audited"]
    L += ["## 4. Pentest các target có tên", "", "Nguồn: `outputs/reports/all_profiles_audit_summary.json`", "",
          f"- PASS/FAIL đúng (luật): {au['verdict_pass_fail_matches']}/{n}",
          f"- Lớp lỗi đúng — luật: {au['rule_correct_detections']}/{n}, model (tham khảo): {au['model_correct_detections']}/{n}",
          f"- Tổng request: {au['total_requests']:,}", "",
          "| Target | Kỳ vọng | Verdict (luật) | Findings | Model | Request |", "|---|---|---|---|---|---|"]
    for r in au["reports"]:
        sp = r["server_profile"]
        L.append(f"| T{sp['target_id']:02d} {sp['name']} | {sp['expected_verdict']} | {r['pentest_verdict']} | "
                 f"{', '.join(f['finding_id'] for f in r['findings']) or '-'} | {r['track_a_detection']['consensus_class_name']} | "
                 f"{r['requests_used']} |")
    L.append("")

    # 5. Measured dataset
    md = load("data/processed/measured/dataset_metadata.json")
    cnt = md["counts_by_split_and_label"]
    L += ["## 5. Dataset đo từ service hộp đen", "", "Nguồn: `data/processed/measured/dataset_metadata.json`", "",
          f"- {md['total_samples']:,} service, {md['total_requests']:,} request, {md['elapsed_s']} s, seed {md['seed']}, "
          f"commit `{md['generator_commit'][:7]}`",
          "- " + ", ".join(f"{s_}: {sum(cnt[s_].values())}" for s_ in ("train", "val", "test", "ood", "multi")), ""]

    # 6. Track A
    bl = load("outputs/reports/track_a_baselines.json")
    L += ["## 6. Track A: model so với baseline", "",
          "Nguồn: `outputs/reports/track_a_baselines.json`, `outputs/saved_models/evaluation_summary.json`", "",
          "| Phương pháp | Test acc | CI95 | OOD acc | CI95 OOD |", "|---|---|---|---|---|"]
    for name, key in (("Luật bằng chứng Track B", "rules_track_b"), ("Đoán lớp đông nhất", "majority_class"),
                      ("Nhãn xáo trộn (RF)", "random_label_control"), ("RF chỉ đặc trưng ciphertext", "rf_ciphertext_only")):
        r = bl[key]
        L.append(f"| {name} | {pct(r['test']['accuracy'])} | {ci(r['test']['ci95']['accuracy'])} | "
                 f"{pct(r['ood']['accuracy'])} | {ci(r['ood']['ci95']['accuracy'])} |")
    for m, r in bl["trained_models"].items():
        L.append(f"| {m} | {pct(r['test_accuracy'])} | {ci((r['test_ci95'] or {}).get('accuracy'))} | "
                 f"{pct(r['ood_accuracy'])} | {ci((r['ood_ci95'] or {}).get('accuracy'))} |")
    L += ["", "Bỏ từng nhóm đặc trưng (RF):", ""]
    for g, r in bl["ablation_drop_group"].items():
        L.append(f"- bỏ `{g}`: test {pct(r['test']['accuracy'])}, OOD {pct(r['ood']['accuracy'])}")
    # 7. Track A cryptanalysis (S-AES)
    sa = load("outputs/reports/saes_experiments.json")
    L += ["", "## 7. Track A: dự đoán bit khóa S-AES bằng neural network", "",
          "Nguồn: `outputs/reports/saes_experiments.json` (chi tiết: `saes_experiments.md`)", "",
          f"- {sa['cipher']}; {sa['attack_model']}",
          f"- Mỗi lần: {sa['sizes']}, seed {sa['seeds']}, commit `{sa['commit'][:7]}`, {sa['seconds']} s",
          "- Mức ngẫu nhiên: 50%", "",
          "| Vòng | Split | Phương pháp | Bit đúng (TB seed) | CI95 (seed đầu) | Đúng cả 16 bit |", "|---|---|---|---|---|---|"]
    for r in sa["summary"]["rows"]:
        L.append(f"| {r['rounds']} | {r['split']} | {r['method']} | {100 * r['bit_accuracy_mean']:.2f}% | "
                 f"[{100 * r['ci95_seed0'][0]:.2f}–{100 * r['ci95_seed0'][1]:.2f}] | {100 * r['full_key_success_mean']:.3f}% |")
    L += ["", "Đường học (MLP, split theo khóa): " + ", ".join(
        f"{e['rounds']} vòng/{e['train_size']:,} mẫu: {100 * e['bit_accuracy']:.2f}%" for e in sa["learning_curve"]), "",
          "Vét cạn 2^16 khóa: " + "; ".join(
        f"{b['rounds']} vòng, {b['pairs']} cặp: khóa đúng trong ứng viên {100 * b['true_key_in_candidates']:.0f}%, "
        f"TB {b['mean_candidates']:.2f} ứng viên" for b in sa["brute_force"])]
    L += ["", "## 8. Giới hạn cần nói rõ khi trình bày", "",
          "- Service là service lab do nhóm viết, lỗi cài sẵn; chưa thử trên hệ thống thật bên ngoài.",
          "- Lớp KDF yếu chỉ bắt được khi mật khẩu nằm trong từ điển của auditor (cố ý chỉ phủ một phần).",
          "- Kết quả timing phụ thuộc máy và tải; ngưỡng TVLA 4.5 cố định từ trước.",
          "- Model ML/DL giảm rõ trên OOD; vì vậy kết luận PASS/FAIL lấy từ luật bằng chứng, model chỉ tham khảo.",
          "- Số CVE theo năm 2024–2025 thấp do NVD còn tồn đọng CVE chưa gắn CWE.", ""]
    text = "\n".join(L)
    (ROOT / "docs" / "SLIDE_NUMBERS.md").write_text(text, encoding="utf-8")
    return text


if __name__ == "__main__":
    print(main())
