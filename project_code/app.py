"""
Giao diện Web Thực Nghiệm & Mô Phỏng Hệ Thống Pentest Lỗ Hổng AES 3-Track (Streamlit)
Chạy ứng dụng bằng lệnh:
    streamlit run project_code/app.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import pandas as pd
import plotly.express as px
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

DATA_DIR = BASE_DIR / "data"
PROC_DIR = DATA_DIR / "processed"
OUTPUT_DIR = BASE_DIR / "outputs"
MODELS_DIR = OUTPUT_DIR / "saved_models"
CHARTS_DIR = OUTPUT_DIR / "charts"
REPORTS_DIR = OUTPUT_DIR / "reports"
MEASURED_DIR = PROC_DIR / "measured"
CVE_DIR = DATA_DIR / "cve"

from track_a_ml_dl.dataset_builder import (
    AES_10_VULNERABILITIES_CATALOG,
    FEATURE_NAMES,
)
from track_a_ml_dl.measured_dataset import build_measured_dataset
from track_a_ml_dl.trainer_evaluator import resolve_dataset_path, train_and_evaluate_all
from track_b_pentest.cve_refs import OWASP_LABEL, OWASP_URL, cve_refs_for_class, findings_markdown
from track_b_pentest.pentest_aes_server_and_auditor import (
    AESSystemPentestAuditor,
    PENTEST_TARGETS,
)
from track_c_llm_advisor.llm_security_advisor import (
    LIGHTWEIGHT_GEMINI_MODELS,
    generate_vulnerability_advisory,
    load_env_config,
    save_env_config,
)

N_TARGETS = len(PENTEST_TARGETS)
N_PASS_TARGETS = sum(1 for t in PENTEST_TARGETS.values() if t["expected_verdict"] == "PASS")
N_FAIL_TARGETS = N_TARGETS - N_PASS_TARGETS

st.set_page_config(
    page_title="AES-Pentest AI | ML/DL + System Pentest + Gemini Advisor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def render_header() -> None:
    st.markdown(
        """
        <div style="background: linear-gradient(95deg, #0f172a 0%, #1e3a8a 55%, #0f766e 100%);
                    padding: 1.25rem 1.6rem; border-radius: 12px; color: white; margin-bottom: 1.1rem;
                    box-shadow: 0 4px 14px rgba(15,23,42,0.18);">
            <h2 style="margin:0; color:white;">🛡️ Hệ Thống Phân Tích & Pentest Lỗ Hổng Triển Khai AES (3-Track AI Platform)</h2>
            <p style="margin:0.4rem 0 0 0; opacity:0.94; font-size:0.95rem;">
                <b>Đồ án Môn học Mật mã học (NT2205 / NT219)</b> — Học viên: <b>Võ Anh Kiệt (MSHV: 26848109)</b>,
                <b>Trần Đặng Hồng Loan (MSHV: 250202010)</b> |
                <b>Trường ĐH Công nghệ Thông tin — ĐHQG-HCM (UIT - VNUHCM)</b><br/>
                <b>Track A:</b> Phân tích mật mã S-AES bằng neural network &nbsp;|&nbsp;
                <b>Track B:</b> Sinh input → gửi service → kiểm tra lỗi, kết luận theo bằng chứng (OWASP A04:2025) &nbsp;|&nbsp;
                <b>Track C:</b> LLM Advisor (Google AI Studio <code>.env</code>) &nbsp;|&nbsp; <b>Bộ phân loại:</b> 6 model ML/DL trên dataset đo (tham khảo)
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _load_json_if_exists(path: Path) -> Dict[str, Any] | None:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


@st.cache_data(show_spinner=False)
def _load_dataset_csv(csv_path_str: str, mtime: float) -> pd.DataFrame:
    return pd.read_csv(csv_path_str)


def render_sidebar() -> Dict[str, str]:
    env_cfg = load_env_config()
    with st.sidebar:
        st.header("⚙️ Bảng Trạng Thái Pipeline")

        has_data = resolve_dataset_path(DATA_DIR).exists()
        has_models = (MODELS_DIR / "ml_models.joblib").exists() and (MODELS_DIR / "dl_models.pt").exists()
        has_audit = (REPORTS_DIR / "latest_audit_report.json").exists()
        has_key = bool(env_cfg.get("GEMINI_API_KEY", "").strip())

        st.markdown(
            f"""
            - **Dataset đo thật:** {'✅ Sẵn sàng' if has_data else '⚠️ Chưa tạo'}
            - **Bộ phân loại (6 model ML/DL):** {'✅ Đã huấn luyện' if has_models else '⚠️ Chưa train'}
            - **Track A (S-AES):** {'✅ Có kết quả' if (REPORTS_DIR / "saes_experiments.json").exists() else 'ℹ️ Chưa chạy'}
            - **Track B (Pentest Report):** {'✅ Có báo cáo' if has_audit else 'ℹ️ Chưa chạy'}
            - **Track C (.env Gemini Key):** {'✅ Đã nạp key' if has_key else '🟡 Chế độ Offline Expert'}
            """
        )
        st.divider()

        st.subheader("🔑 Cấu hình Google AI Studio (.env)")
        st.caption(f"Tệp cấu hình: `{env_cfg['env_path']}`")
        key_input = st.text_input(
            "GEMINI_API_KEY",
            value=env_cfg.get("GEMINI_API_KEY", ""),
            type="password",
            help="Dán API Key từ Google AI Studio (https://aistudio.google.com/apikey).",
        )
        current_model = env_cfg.get("GEMINI_MODEL", "gemini-3.1-flash-lite")
        model_opts = LIGHTWEIGHT_GEMINI_MODELS
        model_sel = st.selectbox(
            "Model nhẹ & tiết kiệm chi phí",
            model_opts,
            index=model_opts.index(current_model) if current_model in model_opts else 0,
            help="Khuyên dùng gemini-3.1-flash-lite hoặc gemini-flash-lite-latest cho mô phỏng nhanh và rẻ.",
        )
        if st.button("💾 Lưu cấu hình vào .env", width="stretch"):
            saved_path = save_env_config(key_input, model_sel)
            st.success(f"Đã lưu vào `{saved_path.name}`!")
            env_cfg = load_env_config()

        st.divider()
        st.info(
            "💡 **Kiến trúc 3 Track:**\n"
            "1. **Track B**: Probe gửi input vào service AES hộp đen (127.0.0.1), kết luận **PASS / FAIL** theo bằng chứng, gắn CWE + CVE đã đối chiếu NVD.\n"
            "2. **Bộ phân loại**: 3 ML + 3 DL học trên đặc trưng đo được, cho ý kiến tham khảo; mâu thuẫn với luật thì báo cần người xem.\n"
            "3. **Track A**: neural network dự đoán bit khóa S-AES, so với vét cạn và đối chứng nhãn xáo trộn.\n"
            "4. **Track C**: LLM giải thích finding và đề xuất bản vá, chỉ trích CVE trong danh sách đã kiểm tra."
        )
    return env_cfg


def render_track_a_data_tab() -> None:
    st.subheader("1.1. 10 Lớp Lỗi AES (+1 Lớp An Toàn) — CWE & CVE Đã Đối Chiếu NVD")
    st.markdown(
        f"Mỗi lớp lỗi gắn với CWE thuộc [{OWASP_LABEL}]({OWASP_URL}) và 2–3 CVE thật cùng loại, "
        "lấy từ NVD (`data/cve/aes_class_cve_mapping.json`). Dataset đo **không gán đặc trưng theo nhãn**: "
        "mỗi mẫu là một service AES hộp đen chạy trên 127.0.0.1, đặc trưng là giá trị probe đo được."
    )

    catalog_rows = [{"Class": "0 [PASS]", "Mã": "PASS-00", "Tên": "SECURE_AES_GCM_BASELINE", "Mode": "AES-GCM",
                     "CWE": "-", "CVE (NVD)": "-", "Cơ chế / chỉ báo": "Nonce 96-bit ngẫu nhiên, tag 128-bit, lỗi đồng nhất."}]
    for item in AES_10_VULNERABILITIES_CATALOG:
        refs = cve_refs_for_class(item["class_id"])
        catalog_rows.append({
            "Class": f"{item['class_id']} [FAIL]", "Mã": item["vuln_id"], "Tên": item["title"], "Mode": item["mode"],
            "CWE": item["cwe"], "CVE (NVD)": ", ".join(r["cve_id"] for r in refs),
            "Cơ chế / chỉ báo": item["math_mechanism"],
        })
    st.dataframe(pd.DataFrame(catalog_rows), width="stretch", hide_index=True, height=420)
    with st.expander("🔗 Link NVD của từng CVE", expanded=False):
        for item in AES_10_VULNERABILITIES_CATALOG:
            refs = cve_refs_for_class(item["class_id"])
            st.markdown(f"**{item['vuln_id']} — {item['title']}**: " + "; ".join(
                f"[{r['cve_id']}]({r['link']}) ({', '.join(r['nvd_cwes'])}, CVSS {r['cvss_score']})" for r in refs))

    cve_stats = _load_json_if_exists(CVE_DIR / "cve_stats.json")
    if cve_stats:
        st.divider()
        st.subheader("1.2. Dataset CVE Theo OWASP A04:2025 (NVD API 2.0)")
        a04, aes = cve_stats["a04_all"], cve_stats["a04_aes_related"]
        c1, c2, c3 = st.columns(3)
        c1.metric("CVE thuộc 32 CWE của A04:2025", f"{a04['total']:,}")
        c2.metric("Trong đó liên quan AES/IV/nonce/KDF", f"{aes['total']:,}")
        c3.metric("Ngày tải", cve_stats["generated_at"][:10])
        g1, g2 = st.columns(2)
        with g1:
            df_cwe = pd.DataFrame(list(a04["by_a04_cwe"].items())[:12], columns=["CWE", "Số CVE"])
            st.plotly_chart(px.bar(df_cwe, x="CWE", y="Số CVE", title="CWE nhiều CVE nhất (A04:2025)").update_layout(height=320),
                            width="stretch")
        with g2:
            df_year = pd.DataFrame(list(a04["by_year"].items()), columns=["Năm", "Số CVE"])
            st.plotly_chart(px.bar(df_year, x="Năm", y="Số CVE", title="Số CVE theo năm công bố").update_layout(height=320),
                            width="stretch")
        st.caption("Nguồn và giới hạn: `docs/DATA_SOURCES.md`.")

    conf = _load_json_if_exists(REPORTS_DIR / "conformance_results.json")
    if conf:
        st.divider()
        st.subheader("1.3. Kiểm Tra Implementation AES Bằng Vector Chuẩn (NIST CAVP + Wycheproof)")
        k = conf["nist_cavp_kat_aes"]
        rows = [{"Bộ vector": "NIST CAVP KAT_AES (ECB+CBC)", "Biến thể service": "lõi AES", "Valid đúng": f"{k['passed']}/{k['total']}",
                 "Invalid bị từ chối": "-", "Bỏ qua": 0}]
        for key, label in (("wycheproof_aes_gcm", "Wycheproof AES-GCM"), ("wycheproof_aes_cbc_pkcs5", "Wycheproof AES-CBC-PKCS5")):
            for v, r in conf[key]["variants"].items():
                rows.append({"Bộ vector": label, "Biến thể service": v, "Valid đúng": f"{r['valid_ok']}/{r['valid_total']}",
                             "Invalid bị từ chối": f"{r['invalid_rejected']}/{r['invalid_total']}", "Bỏ qua": r["skipped_unsupported"]})
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.info(conf["interpretation"])

    st.divider()
    st.subheader("1.4. Dataset Đo Từ Service Hộp Đen")
    col_a, col_b, col_c = st.columns([1.1, 1.0, 1.2])
    with col_a:
        per_class = st.slider("Số service mỗi lớp", 20, 300, 200, 10)
    with col_b:
        seed_val = st.number_input("Random Seed", min_value=1, max_value=9999, value=42, step=1)
    with col_c:
        st.write("")
        st.write("")
        if st.button("🚀 Đo lại dataset (vài phút)", type="primary", width="stretch"):
            log_box = st.empty()
            logs = []

            def _log(msg: str) -> None:
                logs.append(msg)
                log_box.code("\n".join(logs[-8:]), language="text")

            with st.spinner("Đang audit các service AES hộp đen trên 127.0.0.1..."):
                meta = build_measured_dataset(DATA_DIR, samples_per_class=per_class, seed=int(seed_val), log_fn=_log)
            st.success(f"Đã đo xong {meta['total_samples']:,} service ({meta['total_requests']:,} request, {meta['elapsed_s']} s).")
            st.cache_data.clear()

    meta = _load_json_if_exists(MEASURED_DIR / "dataset_metadata.json")
    csv_path = MEASURED_DIR / "aes_vulnerability_dataset.csv"
    if not meta or not csv_path.exists():
        st.warning("⚠️ Chưa có dataset đo thật trong `data/processed/measured/`. Bấm nút đo dataset ở trên.")
        return
    counts = meta["counts_by_split_and_label"]
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Tổng số service", f"{meta['total_samples']:,}")
    m2.metric("Train / Val / Test", " / ".join(str(sum(counts[s].values())) for s in ("train", "val", "test")))
    m3.metric("OOD / Multi-bug", f"{sum(counts['ood'].values())} / {sum(counts['multi'].values())}")
    m4.metric("Request đã gửi", f"{meta['total_requests']:,}")
    st.caption(f"Sinh lúc {meta['generated_at']} ở commit `{meta['generator_commit'][:7]}`, seed {meta['seed']}, {meta['elapsed_s']} s.")
    with st.expander("Biến thể giữ riêng cho tập OOD (không có trong train)", expanded=False):
        for k_, v_ in meta["ood_rules"].items():
            st.markdown(f"- Lớp {k_}: {v_}")

    df = _load_dataset_csv(str(csv_path), csv_path.stat().st_mtime)
    feat_choice = st.selectbox("Chọn đặc trưng để xem phân phối (tập train):", FEATURE_NAMES, index=2)
    fig_box = px.box(df[df["split"] == "train"], x="class_name", y=feat_choice, color="is_vulnerable",
                     color_discrete_map={0: "#10b981", 1: "#ef4444"},
                     title=f"Phân phối `{feat_choice}` đo được theo lớp (Xanh = PASS, Đỏ = lỗi)")
    fig_box.update_layout(height=360, showlegend=False, xaxis_tickangle=-28, margin=dict(l=10, r=10, t=40, b=10))
    st.plotly_chart(fig_box, width="stretch")
    with st.expander("🔍 Xem mẫu dữ liệu thô", expanded=False):
        st.dataframe(df.head(60), width="stretch", height=300)


def render_track_a_models_tab() -> None:
    st.subheader("2.1. Huấn Luyện & Đánh Giá 6 Mô Hình ML / DL (Bộ Phân Loại Tham Khảo)")
    c_ep, c_bs, c_btn = st.columns([1.0, 1.0, 1.2])
    with c_ep:
        epochs = st.slider("Số Epochs (PyTorch Deep Learning)", 10, 50, 24, 2)
    with c_bs:
        batch_size = st.selectbox("Batch Size", [32, 64, 128], index=1)
    with c_btn:
        st.write("")
        st.write("")
        if st.button("🔥 Train & Test 6 Mô Hình", type="primary", width="stretch"):
            if not resolve_dataset_path(DATA_DIR).exists():
                st.error("Chưa có dataset đo thật. Hãy đo dataset ở Tab 1 trước.")
                st.stop()
            log_box = st.empty()
            logs = []

            def _log(msg: str) -> None:
                logs.append(msg)
                log_box.code("\n".join(logs[-10:]), language="text")

            with st.spinner("Đang huấn luyện RandomForest, HistGradientBoosting, SVM-RBF, CryptoMLP, Crypto1DCNN, CryptoBiLSTM..."):
                summary = train_and_evaluate_all(
                    data_dir=DATA_DIR,
                    output_dir=OUTPUT_DIR,
                    epochs=epochs,
                    batch_size=int(batch_size),
                    seed=42,
                    log_fn=_log,
                )
            st.success(
                f"Huấn luyện hoàn tất! Best ML: **{summary['best_ml_model']}** | "
                f"Best DL: **{summary['best_dl_model']}**"
            )

    summary = _load_json_if_exists(MODELS_DIR / "evaluation_summary.json")
    if not summary:
        st.warning("⚠️ Chưa có kết quả huấn luyện. Hãy bấm nút **Train & Test 6 Mô Hình**.")
        return

    splits = summary["dataset_splits"]
    st.caption(f"Dataset: `{Path(splits.get('dataset_file', '')).name}` — chia: {splits.get('split_method', 'stratified row split')}. "
               "Model chỉ để tham khảo; kết luận PASS/FAIL của pentest lấy từ luật bằng chứng Track B.")
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Train / Val / Test / OOD", f"{splits['train_samples']} / {splits['val_samples']} / {splits['test_samples']} / {splits.get('ood_samples', 0)}")
    k2.metric("Best ML Model", summary["best_ml_model"].replace("ML_", ""))
    k3.metric("Best DL Model", summary["best_dl_model"].replace("DL_", ""))
    best_f1 = max(m["macro_f1"] for m in summary["models"].values())
    k4.metric("Highest Macro-F1", f"{best_f1*100:.2f}%")

    rows = []
    for mname, mres in summary["models"].items():
        rows.append(
            {
                "Mô Hình": mname,
                "Nhóm": mres["type"],
                "Accuracy (%)": round(mres["accuracy"] * 100, 2),
                "Macro Precision (%)": round(mres["macro_precision"] * 100, 2),
                "Macro Recall (%)": round(mres["macro_recall"] * 100, 2),
                "Macro F1 (%)": round(mres["macro_f1"] * 100, 2),
                "CI95 Acc test": (f"[{mres['test_ci95']['accuracy'][0]*100:.1f}, {mres['test_ci95']['accuracy'][1]*100:.1f}]"
                                  if mres.get("test_ci95") else "-"),
                "OOD Acc (%)": round(mres["ood"]["accuracy"] * 100, 2) if mres.get("ood") else None,
                "ROC-AUC": mres["roc_auc"],
                "Thời Gian Train (s)": mres["train_time_sec"],
            }
        )
    df_models = pd.DataFrame(rows)

    col_tbl, col_bar = st.columns([1.15, 1.05])
    with col_tbl:
        st.markdown("**Bảng Kết Quả Test 6 Mô Hình Trên 11 Lớp AES:**")
        st.dataframe(df_models, width="stretch", hide_index=True)

        sel_model = st.selectbox("Xem chi tiết Precision / Recall / F1 từng lỗ hổng của model:", list(summary["models"].keys()))
        per_cls = summary["models"][sel_model]["per_class"]
        per_cls_rows = [
            {
                "Lớp (Class)": cname,
                "Precision (%)": round(vals["precision"] * 100, 2),
                "Recall (%)": round(vals["recall"] * 100, 2),
                "F1-Score (%)": round(vals["f1"] * 100, 2),
            }
            for cname, vals in per_cls.items()
        ]
        st.dataframe(pd.DataFrame(per_cls_rows), width="stretch", hide_index=True, height=300)

    with col_bar:
        fig_cmp = px.bar(
            df_models.melt(id_vars=["Mô Hình"], value_vars=["Accuracy (%)", "Macro F1 (%)"], var_name="Chỉ số", value_name="Điểm (%)"),
            x="Mô Hình",
            y="Điểm (%)",
            color="Chỉ số",
            barmode="group",
            color_discrete_sequence=["#2563eb", "#10b981"],
            title="Đối Sánh Accuracy & Macro-F1 Trên Tập Test (11 Lớp)",
        )
        fig_cmp.update_layout(yaxis_range=[0, 102], height=430, xaxis_tickangle=-15)
        st.plotly_chart(fig_cmp, width="stretch")

    base_md = REPORTS_DIR / "track_a_baselines.md"
    if base_md.exists():
        with st.expander("📏 So sánh với baseline: luật Track B, nhãn xáo trộn, chỉ ciphertext, ablation", expanded=True):
            st.markdown(base_md.read_text(encoding="utf-8"))

    st.divider()
    st.subheader("2.2. Biểu Đồ Đánh Giá Chuyên Sâu (Confusion Matrix, ROC-AUC, Learning Curves & TVLA)")
    chart_map = {
        "1. So sánh hiệu năng 6 mô hình ML/DL": CHARTS_DIR / "1_model_comparison_bar.png",
        "2. Confusion Matrix 11 lớp (Best ML vs Best DL)": CHARTS_DIR / "2_confusion_matrices.png",
        "3. Đường cong ROC-AUC đa lớp (11 lớp AES)": CHARTS_DIR / "3_roc_curves_multiclass.png",
        "4. Đường cong Loss & Accuracy khi Train Deep Learning": CHARTS_DIR / "4_dl_training_curves.png",
        "5. Top Feature Importance & Kiểm định kênh kề TVLA": CHARTS_DIR / "5_feature_importance_and_tvla.png",
    }
    chart_label = st.selectbox("Chọn biểu đồ đánh giá bộ phân loại:", list(chart_map.keys()))
    cpath = chart_map[chart_label]
    if cpath.exists():
        st.image(str(cpath), width="stretch")
    else:
        st.info("Chưa có ảnh biểu đồ này. Hãy chạy huấn luyện lại 6 model.")

    saved_files = sorted(MODELS_DIR.glob("*"))
    if saved_files:
        with st.expander("💾 Danh Sách Trọng Số Mô Hình Đã Lưu Trong `outputs/saved_models/`", expanded=False):
            file_rows = [
                {
                    "Tên File": p.name,
                    "Dung Lượng (KB)": round(p.stat().st_size / 1024, 1),
                    "Đường Dẫn": str(p),
                }
                for p in saved_files
                if p.is_file()
            ]
            st.dataframe(pd.DataFrame(file_rows), width="stretch", hide_index=True)


def _display_pentest_report(report: Dict[str, Any]) -> None:
    det = report["track_a_detection"]
    prof = report["server_profile"]
    verdict = report.get("pentest_verdict", det.get("pentest_status", "FAIL"))
    findings = report.get("findings", [])
    n_checks = len(report.get("pentest_checklist", []))
    rule_name = report.get("rule_detected_class_name", det["consensus_class_name"])

    if verdict == "PASS":
        st.success(f"✅ **KẾT QUẢ PENTEST: PASS** — `{prof.get('system_name')}`: không probe nào tìm thấy bằng chứng lỗi.")
    elif verdict == "FAIL":
        st.error(f"🚨 **KẾT QUẢ PENTEST: FAIL** — `{prof.get('system_name')}`: lỗi chính **{rule_name}**, "
                 f"{len(findings)} finding có bằng chứng.")
    else:
        st.warning(f"⚠️ **KẾT QUẢ PENTEST: {verdict}** — audit chưa đủ dữ liệu để kết luận.")
    if report.get("needs_human_review"):
        st.warning(f"🧑‍🔬 Model tham khảo (`{det['consensus_class_name']}`) mâu thuẫn với luật bằng chứng: **cần người kiểm tra**.")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Verdict (luật bằng chứng)", verdict)
    c2.metric("Số request đã gửi", f"{report.get('requests_used', 0):,}")
    c3.metric("Checklist ngưỡng", f"{report.get('passed_checks_count', 0)} / {n_checks} PASS")
    c4.metric("Model (tham khảo)", f"{det['consensus_confidence']*100:.1f}%")

    st.markdown("**Findings, bằng chứng & CVE tham chiếu:**")
    st.markdown(findings_markdown(findings))
    if report.get("evidence_log_path"):
        st.caption(f"Log request/response đầy đủ: `{report['evidence_log_path']}`")

    col_chk, col_votes = st.columns([1.1, 1.0])
    with col_chk:
        st.markdown("**Checklist ngưỡng đặc trưng (tham khảo, không dùng để kết luận):**")
        chk_df = pd.DataFrame(report.get("pentest_checklist", []))
        if not chk_df.empty:
            chk_df = chk_df.rename(
                columns={
                    "check_id": "Mã",
                    "name": "Hạng mục kiểm thử",
                    "metric": "Giá trị đo được",
                    "threshold": "Ngưỡng PASS",
                    "status": "Kết quả",
                }
            )
            st.dataframe(chk_df, width="stretch", hide_index=True, height=345)

    with col_votes:
        st.markdown("**Phân Tích Dự Đoán Từng Mô Hình (3 ML + 3 DL):**")
        vote_rows = []
        for mname, mv in det["model_predictions"].items():
            vote_rows.append(
                {
                    "Model": mname,
                    "Verdict": f"{'✅ PASS' if mv['verdict'] == 'PASS' else '🚨 FAIL'}",
                    "Lớp Dự Đoán": mv["predicted_class_name"],
                    "Confidence (%)": round(mv["confidence"] * 100, 2),
                }
            )
        st.dataframe(pd.DataFrame(vote_rows), width="stretch", hide_index=True, height=260)
        st.caption(f"Mô tả chuẩn: {report.get('detected_class_description', '')}")

    chart_path = Path(report.get("diagnostic_chart_path", ""))
    if chart_path.exists():
        st.image(str(chart_path), width="stretch")

    with st.expander("📡 Xem toàn bộ 22 chỉ số Telemetry đo được từ mục tiêu", expanded=False):
        feat_items = [{"Đặc trưng Telemetry": k, "Giá trị đo": v} for k, v in report["telemetry_features"].items()]
        st.dataframe(pd.DataFrame(feat_items), width="stretch", hide_index=True)


def render_track_a_saes_tab() -> None:
    from track_a_cryptanalysis import saes
    from track_a_cryptanalysis.saes_experiment import brute_force

    st.subheader("A.1. Kiểm Tra S-AES Bằng Ví Dụ Chuẩn (Musa, Schaefer, Wedig 2003)")
    ct = saes.encrypt(0x6F6B, 0xA73B)
    ks = saes.expand_key(0xA73B)
    c1, c2, c3 = st.columns(3)
    c1.metric("Plaintext / Key", "0x6F6B / 0xA73B")
    c2.metric("Ciphertext tính được", f"0x{ct:04X}", "khớp bài báo" if ct == 0x0738 else "SAI", delta_color="off")
    c3.metric("Round keys", " ".join(f"{k:04X}" for k in ks))

    path = REPORTS_DIR / "saes_experiments.json"
    if not path.exists():
        st.info("Chưa có kết quả. Chạy `python -m track_a_cryptanalysis.saes_experiment` (khoảng vài phút).")
        return
    res = json.loads(path.read_text(encoding="utf-8"))
    st.subheader("A.2. Neural Network Dự Đoán Bit Khóa Từ Cặp (P, C)")
    st.caption(f"{res['cipher']} · {res['attack_model']} · train/val/test = {res['sizes']} · seeds {res['seeds']} · "
               f"commit `{res['commit'][:7]}` · nguồn `outputs/reports/saes_experiments.json`")
    names = {"mlp": "MLP", "linear": "Logistic", "majority_bit": "Majority bit", "mlp_random_labels": "MLP (random labels)"}
    rows = [{"Rounds": r["rounds"], "Split": r["split"], "Method": names[r["method"]],
             "Bit accuracy (%)": round(100 * r["bit_accuracy_mean"], 2),
             "Std": round(100 * r["bit_accuracy_std"], 2),
             "Full-key success (%)": round(100 * r["full_key_success_mean"], 3)}
            for r in res["summary"]["rows"]]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    lc = pd.DataFrame([{"Train size": e["train_size"], "Bit accuracy (%)": 100 * e["bit_accuracy"],
                        "Cipher": f"S-AES {e['rounds']} round(s)"} for e in res["learning_curve"]])
    fig = px.line(lc, x="Train size", y="Bit accuracy (%)", color="Cipher", markers=True, log_x=True,
                  title="Learning curve (key-split test set; random guess = 50%)")
    fig.add_hline(y=50, line_dash="dot")
    st.plotly_chart(fig, width="stretch")

    st.subheader("A.3. Baseline Cổ Điển: Brute-Force 2^16 Khóa")
    st.dataframe(pd.DataFrame([{"Rounds": b["rounds"], "Known pairs": b["pairs"],
                                "True key found (%)": 100 * b["true_key_in_candidates"],
                                "Mean candidates": round(b["mean_candidates"], 2),
                                "Unique key (%)": round(100 * b["unique_key_rate"], 1),
                                "Encryptions": b["encryptions_per_attack"]} for b in res["brute_force"]]),
                 hide_index=True, width="stretch")
    if st.button("🔓 Chạy thử brute-force trên một khóa ngẫu nhiên (S-AES 2 vòng, 2 cặp)"):
        r = brute_force(rounds=2, n_pairs=2, trials=1, seed=int(pd.Timestamp.now().timestamp()))
        st.success(f"Tìm thấy khóa đúng: {'có' if r['true_key_in_candidates'] == 1 else 'không'} · "
                   f"{r['mean_candidates']:.0f} ứng viên · {r['encryptions_per_attack']:,} phép mã hóa · "
                   f"{r['seconds_per_attack'] * 1000:.1f} ms")


def render_track_b_tab() -> None:
    st.subheader(f"3.1. Pentest {N_TARGETS} Service AES Hộp Đen (Sinh Input → Gửi → Kiểm Tra Lỗi)")
    st.markdown(
        f"Mỗi target là một service AES thật chạy trên 127.0.0.1, chỉ mở API công khai (encrypt/decrypt). "
        f"Bộ probe sinh input, gửi vào service và kiểm tra phản hồi; kết luận theo bằng chứng. "
        f"Có **{N_PASS_TARGETS} target an toàn** và **{N_FAIL_TARGETS} target có lỗi** (bên kiểm tra không được biết trước)."
    )

    models_ready = (MODELS_DIR / "ml_models.joblib").exists() and (MODELS_DIR / "dl_models.pt").exists()
    if not models_ready:
        st.warning("⚠️ Cần huấn luyện 6 mô hình ở **Tab Bộ phân loại** trước khi chạy Pentest ở Track B.")
        return

    mode_tab1, mode_tab2 = st.tabs(
        [
            f"🎯 Pentest {N_TARGETS} Target (Socket Testbed)",
            "🧪 Phòng Lab Pentest Tùy Chỉnh (Interactive What-If)",
        ]
    )

    with mode_tab1:
        target_options = [
            f"Target {pid:02d} [{p['expected_verdict']}] — {p['system_name']} ({p['domain']})"
            for pid, p in sorted(PENTEST_TARGETS.items())
        ]
        selected_label = st.selectbox("Chọn hệ thống mục tiêu cần Pentest:", target_options)
        selected_pid = int(selected_label.split()[1])
        target_info = PENTEST_TARGETS[selected_pid]

        col_info, col_code = st.columns([1.05, 1.15])
        with col_info:
            st.markdown(
                f"""
                - **Hệ thống:** {target_info['system_name']}
                - **Lĩnh vực (Domain):** `{target_info['domain']}`
                - **Kiến trúc / Giao thức:** `{target_info['protocol']}`
                - **Thuật toán cấu hình:** `{target_info['cipher_suite']}`
                - **Kỳ vọng kiểm thử:** **`{target_info['expected_verdict']}`** (`{target_info['expected_class_name']}`)
                """
            )
        with col_code:
            st.code(target_info["code_snippet"], language="python")

        b_col1, b_col2 = st.columns(2)
        with b_col1:
            if st.button("🚀 Chạy Live Pentest Trên Mục Tiêu Này", type="primary", width="stretch"):
                with st.spinner("Đang khởi chạy service mục tiêu & chạy các probe qua TCP..."):
                    auditor = AESSystemPentestAuditor(models_dir=MODELS_DIR, output_dir=OUTPUT_DIR)
                    rep = auditor.audit_profile_in_testbed(selected_pid)
                    st.session_state["latest_audit_report"] = rep
                st.toast("Pentest hoàn tất! Đã cập nhật kết quả sang Track C.", icon="🛡️")

        with b_col2:
            if st.button(f"📊 Pentest toàn bộ {N_TARGETS} target", width="stretch"):
                with st.spinner(f"Đang pentest {N_TARGETS} target..."):
                    auditor = AESSystemPentestAuditor(models_dir=MODELS_DIR, output_dir=OUTPUT_DIR)
                    batch_summary = auditor.audit_all_profiles()
                    st.session_state["batch_pentest_summary"] = batch_summary
                    if batch_summary.get("reports"):
                        st.session_state["latest_audit_report"] = batch_summary["reports"][-1]
                st.success(
                    f"Xong {batch_summary['total_profiles_audited']} target. PASS/FAIL đúng (luật): "
                    f"**{batch_summary['verdict_pass_fail_matches']}/{batch_summary['total_profiles_audited']}** | "
                    f"Đúng lớp lỗi — luật: **{batch_summary['rule_correct_detections']}**, "
                    f"model: **{batch_summary['model_correct_detections']}**"
                )

        batch_summary = st.session_state.get("batch_pentest_summary") or _load_json_if_exists(
            REPORTS_DIR / "all_profiles_audit_summary.json"
        )
        if batch_summary and batch_summary.get("reports"):
            with st.expander(f"📋 Tổng hợp kết quả {len(batch_summary['reports'])} target", expanded=True):
                s_rows = []
                for r in batch_summary["reports"]:
                    sp = r["server_profile"]
                    det = r["track_a_detection"]
                    s_rows.append(
                        {
                            "ID": f"T{sp['target_id']:02d}",
                            "Hệ Thống": sp["system_name"],
                            "Lĩnh Vực": sp["domain"],
                            "Kỳ Vọng": sp["expected_verdict"],
                            "Verdict (luật)": r["pentest_verdict"],
                            "Findings": ", ".join(f["finding_id"] for f in r.get("findings", [])) or "-",
                            "CVE tham chiếu": ", ".join(c["cve_id"] for f in r.get("findings", [])[:1] for c in f.get("cve_refs", [])[:2]) or "-",
                            "Luật đúng lớp": "✅" if r.get("rule_detected_class_id") == sp["expected_class_id"] else "⚠️",
                            "Model (tham khảo)": det["consensus_class_name"],
                            "Cần người xem": "⚠️" if r.get("needs_human_review") else "",
                        }
                    )
                st.dataframe(pd.DataFrame(s_rows), width="stretch", hide_index=True, height=340)
                matrix_img = Path(batch_summary.get("summary_chart_path", ""))
                if matrix_img.exists():
                    st.image(str(matrix_img), width="stretch")

    with mode_tab2:
        st.markdown("Tùy chỉnh cấu hình: app dựng một service AES thật theo cấu hình này rồi audit hộp đen như các target khác.")
        c_s1, c_s2, c_s3 = st.columns(3)
        with c_s1:
            custom_name = st.text_input("Tên hệ thống mô phỏng", value="Payment Microservice Custom Lab")
            custom_domain = st.text_input("Ngữ cảnh ứng dụng", value="FinTech API / Storage")
            aes_mode = st.selectbox("Chế độ AES", ["AES-GCM", "AES-CBC", "AES-ECB", "AES-CTR"])
        with c_s2:
            iv_policy = st.selectbox(
                "Chính sách IV / Nonce",
                ["CSPRNG Random", "Static / All-Zero IV", "Sequential Counter (+1)", "Nonce Reuse Pool", "CTR Counter Reset"],
            )
            pad_oracle = st.slider("Tỷ lệ rò rỉ Padding Oracle", 0.0, 1.0, 0.02, 0.05)
            timing_delta = st.slider("Chênh lệch thời gian xử lý (Timing Δt µs)", 0.0, 50.0, 1.0, 1.0)
        with c_s3:
            tag_bits = st.selectbox("Độ dài Authentication Tag (bit)", [128, 96, 32, 16, 0], index=0)
            tag_forge = st.slider("Tỷ lệ chấp nhận Tag giả mạo", 0.0, 1.0, 0.0, 0.05)
            kdf_strong = st.checkbox("Dùng KDF chuẩn (Argon2id / PBKDF2 + Salt)", value=True)
            bitflip_vuln = st.checkbox("Không xác thực MAC (Cho phép CBC Bit-Flip)", value=False)

        if st.button("🧪 Thực Thi Pentest Mô Phỏng Ngay", type="primary"):
            with st.spinner("Đang dựng service theo cấu hình & chạy probe..."):
                auditor = AESSystemPentestAuditor(models_dir=MODELS_DIR, output_dir=OUTPUT_DIR)
                rep = auditor.run_custom_pentest_simulation(
                    system_name=custom_name,
                    domain=custom_domain,
                    aes_mode=aes_mode,
                    iv_policy=iv_policy,
                    padding_oracle_leak=pad_oracle,
                    timing_delta_us=timing_delta,
                    tag_bits=int(tag_bits),
                    tag_forgery_rate=tag_forge,
                    kdf_strong=kdf_strong,
                    unauthenticated_cbc_bitflip=bitflip_vuln,
                )
                st.session_state["latest_audit_report"] = rep
            st.toast("Đã hoàn tất mô phỏng Pentest tùy chỉnh!", icon="🧪")

    st.divider()
    st.subheader("3.2. Chi Tiết Báo Cáo Pentest Gần Nhất")
    latest_rep = st.session_state.get("latest_audit_report") or _load_json_if_exists(
        REPORTS_DIR / "latest_audit_report.json"
    )
    if latest_rep:
        _display_pentest_report(latest_rep)
    else:
        st.info("Chưa có báo cáo Pentest. Hãy chọn 1 mục tiêu ở trên và bấm **Chạy Live Pentest**.")


def render_track_c_tab(env_cfg: Dict[str, str]) -> None:
    st.subheader("4.1. Track C: LLM Security Advisor Phân Tích Kết Quả Pentest (PASS / FAIL)")
    st.markdown(
        "Sau khi **Track B** hoàn tất Pentest, **Track C** đọc finding, bằng chứng và CVE tham chiếu (đã đối chiếu NVD):  \n"
        "- Nếu kết quả là **PASS**: Xác nhận hệ thống an toàn và đề xuất các nguyên tắc duy trì bảo mật.  \n"
        "- Nếu kết quả là **FAIL**: Giải thích nguyên nhân toán học, chỉ số vi phạm và sinh hướng dẫn + bản vá code chi tiết.  \n"
        "Hỗ trợ gọi **Google AI Studio** qua file `.env` (chạy model nhẹ & rẻ như `gemini-3.1-flash-lite`) hoặc **Built-in Expert Engine** khi offline."
    )

    latest_rep = st.session_state.get("latest_audit_report") or _load_json_if_exists(
        REPORTS_DIR / "latest_audit_report.json"
    )
    if not latest_rep:
        st.warning("⚠️ Chưa có báo cáo Pentest từ Track B. Hãy qua **Tab 3 (Track B)** chạy Pentest một hệ thống trước.")
        return

    prof = latest_rep["server_profile"]
    det = latest_rep["track_a_detection"]
    verdict = latest_rep.get("pentest_verdict", det.get("pentest_status", "FAIL"))

    c_sum1, c_sum2, c_sum3 = st.columns([1.4, 0.8, 0.8])
    c_sum1.info(f"**Mục tiêu đang phân tích:** `{prof.get('system_name')}` ({prof.get('domain')})")
    if verdict == "PASS":
        c_sum2.success("**Trạng thái Pentest:** `PASS`")
    else:
        c_sum2.error(f"**Trạng thái Pentest:** `{verdict}`")
    c_sum3.metric("Lớp lỗi (luật)", latest_rep.get("rule_detected_class_name", det["consensus_class_name"]).split("_", 2)[-1][:22])

    c_prov, c_mod, c_go = st.columns([1.0, 1.1, 1.1])
    with c_prov:
        provider = st.selectbox(
            "Provider LLM Advisor",
            ["auto", "gemini", "expert_kb", "openai", "ollama"],
            index=0,
            help="`auto`: tự dùng GEMINI_API_KEY từ `.env` nếu có, ngược lại dùng Built-in Expert Engine.",
        )
    with c_mod:
        default_gem = env_cfg.get("GEMINI_MODEL", "gemini-3.1-flash-lite")
        model_opts = LIGHTWEIGHT_GEMINI_MODELS
        selected_model = st.selectbox(
            "Model Google AI Studio (nhẹ & rẻ)",
            model_opts,
            index=model_opts.index(default_gem) if default_gem in model_opts else 0,
        )
    with c_go:
        st.write("")
        st.write("")
        run_advise = st.button("🤖 Phân Tích & Sinh Khuyến Nghị Track C", type="primary", width="stretch")

    if run_advise:
        with st.spinner(f"Đang phân tích báo cáo Pentest ({verdict}) với `{provider}`..."):
            adv_res = generate_vulnerability_advisory(
                audit_report=latest_rep,
                output_dir=OUTPUT_DIR,
                provider=provider,
                model_name=selected_model,
            )
            st.session_state["latest_track_c_res"] = adv_res

    adv_res = st.session_state.get("latest_track_c_res")
    if not adv_res:
        saved_md = REPORTS_DIR / "latest_track_c_advisory.md"
        if saved_md.exists():
            adv_res = {
                "engine_used": "Saved Track C Advisory Report",
                "fallback_reason": "",
                "prompt": "",
                "advisory_markdown": saved_md.read_text(encoding="utf-8"),
                "advisory_path": str(saved_md),
            }

    if adv_res:
        engine_used = adv_res.get("engine_used", "")
        if "Google AI Studio" in engine_used:
            st.success(f"🌐 **Engine đang dùng:** `{engine_used}` (Kết nối Google AI Studio từ `.env` thành công)")
        else:
            note = f" — *Lý do fallback: {adv_res['fallback_reason']}*" if adv_res.get("fallback_reason") else ""
            st.info(f"🧠 **Engine đang dùng:** `{engine_used}`{note}")

        st.markdown(adv_res["advisory_markdown"])

        d_col1, d_col2 = st.columns([1.0, 2.0])
        with d_col1:
            st.download_button(
                label="📥 Tải Báo Cáo Khuyến Nghị (.md)",
                data=adv_res["advisory_markdown"],
                file_name=f"track_c_advisory_{prof.get('name', 'target')}.md",
                mime="text/markdown",
            )
        if adv_res.get("prompt"):
            with st.expander("🔍 Xem Grounded Prompt gửi tới Google AI Studio LLM", expanded=False):
                st.code(adv_res["prompt"], language="markdown")


def main() -> None:
    render_header()
    env_cfg = render_sidebar()

    tab1, tab2, tab5, tab3, tab4 = st.tabs(
        [
            "🗂️ Dataset & 10 Lỗ Hổng AES",
            "🧠 Bộ Phân Loại ML/DL (Tham Khảo)",
            "🔐 Track A: Phân Tích Mật Mã S-AES",
            "🛡️ Track B: Pentest Hệ Thống (PASS & FAIL)",
            "🤖 Track C: LLM Security Advisor (.env)",
        ]
    )

    with tab1:
        render_track_a_data_tab()
    with tab2:
        render_track_a_models_tab()
    with tab5:
        render_track_a_saes_tab()
    with tab3:
        render_track_b_tab()
    with tab4:
        render_track_c_tab(env_cfg)


if __name__ == "__main__":
    main()
