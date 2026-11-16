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

from track_a_ml_dl.dataset_builder import (
    AES_10_VULNERABILITIES_CATALOG,
    FEATURE_NAMES,
    build_full_dataset,
)
from track_a_ml_dl.trainer_evaluator import train_and_evaluate_all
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
                <b>Đồ án Môn học Mật mã học (NT2205 / NT219)</b> — Học viên: <b>Võ Anh Kiệt (MSHV: 26848109)</b> |
                <b>Trường ĐH Công nghệ Thông tin — ĐHQG-HCM (UIT - VNUHCM)</b><br/>
                <b>Track A:</b> Dataset Google Wycheproof &amp; 6 Model ML/DL trên 10 Lỗ Hổng AES Phổ Biến (+1 PASS) &nbsp;|&nbsp;
                <b>Track B:</b> Pentest 14 Hệ Thống Đa Ngữ Cảnh (PASS / FAIL) &nbsp;|&nbsp;
                <b>Track C:</b> LLM Advisor (Google AI Studio <code>.env</code>)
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

        has_data = (PROC_DIR / "aes_dataset_tensors.npz").exists()
        has_models = (MODELS_DIR / "ml_models.joblib").exists() and (MODELS_DIR / "dl_models.pt").exists()
        has_audit = (REPORTS_DIR / "latest_audit_report.json").exists()
        has_key = bool(env_cfg.get("GEMINI_API_KEY", "").strip())

        st.markdown(
            f"""
            - **Track A (Dataset 11 lớp):** {'✅ Sẵn sàng' if has_data else '⚠️ Chưa tạo'}
            - **Track A (6 Models ML/DL):** {'✅ Đã huấn luyện' if has_models else '⚠️ Chưa train'}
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
            "1. **Track A**: Train/Test 3 ML + 3 DL nhận diện **10 lỗ hổng AES phổ biến nhất** & trạng thái an toàn.\n"
            "2. **Track B**: Pentest **14 hệ thống thực tế** (API, DB, Cloud S3, Cookie, IoT, VPN, DRM, Backup) với kết quả **PASS / FAIL**.\n"
            "3. **Track C**: LLM giải thích lý do **PASS/FAIL** và khuyến nghị bản vá code."
        )
    return env_cfg


def render_track_a_data_tab() -> None:
    st.subheader("1.1. Danh Mục 10 Lỗ Hổng AES Phổ Biến Nhất (+1 Lớp Chuẩn An Toàn PASS)")
    st.markdown(
        "Dataset của **Track A** kết hợp dữ liệu kiểm thử chuẩn quốc tế **Google / C2SP Wycheproof** "
        "(tải trực tuyến từ GitHub) cùng tín hiệu thực thi mật mã AES và kênh kề thời gian trên **11 lớp** "
        "(**Class 0: PASS An toàn** và **Classes 1..10: 10 lỗ hổng AES phổ biến nhất**)."
    )

    col_act1, col_act2, col_act3 = st.columns([1.1, 1.0, 1.2])
    with col_act1:
        samples_per_class = st.slider("Số mẫu mỗi lớp (Samples / Class)", 150, 600, 400, 50)
    with col_act2:
        seed_val = st.number_input("Random Seed", min_value=1, max_value=9999, value=42, step=1)
    with col_act3:
        st.write("")
        st.write("")
        if st.button("🚀 Tải Wycheproof & Tạo / Làm Mới Dataset Track A", type="primary", width="stretch"):
            log_box = st.empty()
            logs = []

            def _log(msg: str) -> None:
                logs.append(msg)
                log_box.code("\n".join(logs[-8:]), language="text")

            with st.spinner("Đang tải Google Wycheproof & xây dựng bộ dữ liệu 11 lớp..."):
                meta = build_full_dataset(data_dir=DATA_DIR, samples_per_class=samples_per_class, seed=int(seed_val), log_fn=_log)
            st.success(
                f"Đã tạo xong Dataset: **{meta['total_samples']:,} mẫu** "
                f"({meta['num_classes']} lớp, {meta['num_features']} đặc trưng, "
                f"{meta['wycheproof_summary']['total_vectors']:,} vector Wycheproof)!"
            )
            st.cache_data.clear()

    # Show 10 Vulnerabilities Catalog
    catalog_rows = [
        {
            "Class": "0 [PASS]",
            "Mã Lỗ Hổng": "PASS-00",
            "Tên Chuẩn / Lỗ Hổng": "SECURE_AES_GCM_BASELINE (An toàn chuẩn NIST SP 800-38D)",
            "Mode": "AES-256-GCM",
            "CWE": "NONE",
            "CVSS": "0.0 (SAFE)",
            "Cơ Chế Toán Học / Chỉ Báo Chính": "96-bit CSPRNG Nonce duy nhất, 128-bit Tag, Constant-Time, PBKDF2/HKDF.",
        }
    ]
    for item in AES_10_VULNERABILITIES_CATALOG:
        catalog_rows.append(
            {
                "Class": f"{item['class_id']} [FAIL]",
                "Mã Lỗ Hổng": item["vuln_id"],
                "Tên Chuẩn / Lỗ Hổng": item["title"],
                "Mode": item["mode"],
                "CWE": item["cwe"],
                "CVSS": f"{item['cvss_score']} ({item['severity']})",
                "Cơ Chế Toán Học / Chỉ Báo Chính": item["math_mechanism"],
            }
        )
    st.dataframe(pd.DataFrame(catalog_rows), width="stretch", hide_index=True, height=420)

    meta = _load_json_if_exists(PROC_DIR / "dataset_metadata.json")
    csv_path = PROC_DIR / "aes_vulnerability_dataset.csv"
    if not meta or not csv_path.exists():
        st.warning("⚠️ Chưa có Dataset trong `project_code/data/processed/`. Hãy bấm nút tạo Dataset ở trên.")
        return

    st.divider()
    st.subheader("1.2. Thống Kê Dataset & Bộ Kiểm Thử Google / C2SP Wycheproof")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Tổng số mẫu (Samples)", f"{meta['total_samples']:,}")
    m2.metric("Số lớp (1 PASS + 10 Lỗi)", f"{meta.get('num_classes', len(meta['classes']))}")
    m3.metric("Đặc trưng + Chuỗi 1D", f"{meta['num_features']} + {meta['seq_length']}-step")
    m4.metric("Vector Wycheproof", f"{meta['wycheproof_summary']['total_vectors']:,}")

    wp_rows = []
    for fname, info in meta["wycheproof_summary"]["files"].items():
        wp_rows.append(
            {
                "Tệp Wycheproof": fname,
                "Thuật toán": info["algorithm"],
                "Tổng Vectors": info["numberOfTests"],
                "Valid": info["valid"],
                "Invalid (Test Biên/Lỗi)": info["invalid"],
                "Acceptable": info["acceptable"],
            }
        )
    c_wp, c_dist = st.columns([1.05, 1.15])
    with c_wp:
        st.markdown("**Nguồn Vector Chuẩn Quốc Tế Google Wycheproof:**")
        st.dataframe(pd.DataFrame(wp_rows), width="stretch", hide_index=True)

    df = _load_dataset_csv(str(csv_path), csv_path.stat().st_mtime)
    with c_dist:
        st.markdown("**Khám Phá Phân Phối Đặc Trưng Theo 11 Lớp:**")
        feat_choice = st.selectbox("Chọn đặc trưng để trực quan hóa:", FEATURE_NAMES, index=2)
        fig_box = px.box(
            df,
            x="class_name",
            y=feat_choice,
            color="is_vulnerable",
            color_discrete_map={0: "#10b981", 1: "#ef4444"},
            title=f"Phân phối `{feat_choice}` qua 11 lớp (Xanh = PASS, Đỏ = 10 Lỗi AES)",
        )
        fig_box.update_layout(height=330, showlegend=False, xaxis_tickangle=-28, margin=dict(l=10, r=10, t=40, b=10))
        st.plotly_chart(fig_box, width="stretch")

    with st.expander("🔍 Xem mẫu dữ liệu thô (22 Đặc trưng + Nhãn 11 lớp)", expanded=False):
        st.dataframe(df.head(60), width="stretch", height=300)


def render_track_a_models_tab() -> None:
    st.subheader("2.1. Huấn Luyện & Đánh Giá 6 Mô Hình ML / DL (Track A)")
    c_ep, c_bs, c_btn = st.columns([1.0, 1.0, 1.2])
    with c_ep:
        epochs = st.slider("Số Epochs (PyTorch Deep Learning)", 10, 50, 24, 2)
    with c_bs:
        batch_size = st.selectbox("Batch Size", [32, 64, 128], index=1)
    with c_btn:
        st.write("")
        st.write("")
        if st.button("🔥 Train & Test 6 Mô Hình Track A", type="primary", width="stretch"):
            if not (PROC_DIR / "aes_dataset_tensors.npz").exists():
                st.warning("Chưa có Dataset, đang tự động xây dựng Dataset trước...")
                build_full_dataset(DATA_DIR, samples_per_class=400, seed=42)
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
        st.warning("⚠️ Chưa có kết quả huấn luyện Track A. Hãy bấm nút **Train & Test 6 Mô Hình Track A**.")
        return

    splits = summary["dataset_splits"]
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Train / Val / Test", f"{splits['train_samples']} / {splits['val_samples']} / {splits['test_samples']}")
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
        fig_cmp.update_layout(yaxis_range=[80, 102], height=430, xaxis_tickangle=-15)
        st.plotly_chart(fig_cmp, width="stretch")

    st.divider()
    st.subheader("2.2. Biểu Đồ Đánh Giá Chuyên Sâu (Confusion Matrix, ROC-AUC, Learning Curves & TVLA)")
    chart_map = {
        "1. So sánh hiệu năng 6 mô hình ML/DL": CHARTS_DIR / "1_model_comparison_bar.png",
        "2. Confusion Matrix 11 lớp (Best ML vs Best DL)": CHARTS_DIR / "2_confusion_matrices.png",
        "3. Đường cong ROC-AUC đa lớp (11 lớp AES)": CHARTS_DIR / "3_roc_curves_multiclass.png",
        "4. Đường cong Loss & Accuracy khi Train Deep Learning": CHARTS_DIR / "4_dl_training_curves.png",
        "5. Top Feature Importance & Kiểm định kênh kề TVLA": CHARTS_DIR / "5_feature_importance_and_tvla.png",
    }
    chart_label = st.selectbox("Chọn biểu đồ đánh giá Track A:", list(chart_map.keys()))
    cpath = chart_map[chart_label]
    if cpath.exists():
        st.image(str(cpath), width="stretch")
    else:
        st.info("Chưa có ảnh biểu đồ này. Hãy chạy huấn luyện lại Track A.")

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

    if verdict == "PASS":
        st.success(
            f"✅ **KẾT QUẢ PENTEST: PASS (AN TOÀN)** — Hệ thống `{prof.get('system_name')}` đạt chuẩn bảo mật AES!  \n"
            f"Dự đoán đồng thuận: **{det['consensus_class_name']}** ({det['consensus_confidence']*100:.2f}%) | "
            f"Model Vote: **{det['pass_models_count']}/6 PASS**"
        )
    else:
        st.error(
            f"🚨 **KẾT QUẢ PENTEST: FAIL (PHÁT HIỆN LỖ HỔNG)** — Hệ thống `{prof.get('system_name')}` không vượt qua kiểm thử!  \n"
            f"Lỗ hổng phát hiện: **{det['consensus_class_name']}** ({det['consensus_confidence']*100:.2f}%) | "
            f"Model Vote: **{det['fail_models_count']}/6 FAIL** | "
            f"Hạng mục vi phạm: **{report.get('failed_checks_count', 0)}/9**"
        )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Verdict Hệ Thống", verdict)
    c2.metric("Độ Tự Tin Ensemble", f"{det['consensus_confidence']*100:.2f}%")
    c3.metric("Checklist Pentest", f"{report.get('passed_checks_count', 0)} / 9 PASS")
    c4.metric("CWE / Chuẩn", str(prof.get("cwe_id", "N/A")).split(":")[0][:26])

    col_chk, col_votes = st.columns([1.1, 1.0])
    with col_chk:
        st.markdown("**9 Hạng Mục Kiểm Thử Pentest (Active Probes):**")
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
        st.markdown("**Phân Tích Dự Đoán Từng Mô Hình Track A (3 ML + 3 DL):**")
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


def render_track_b_tab() -> None:
    st.subheader("3.1. Ứng Dụng Model Track A Để Pentest 14 Hệ Thống Đa Ngữ Cảnh (PASS & FAIL)")
    st.markdown(
        "Track B thoát khỏi ngữ cảnh chỉ là TLS, triển khai **14 hệ thống thực tế** (API Gateway, PostgreSQL TDE, "
        "Mobile Vault, Cloud S3, Web Cookie, Hospital DB, Financial Bus, SSO, VPN, Webhook, IoT Firmware, DRM License, "
        "Backup Archive, Role Cookie) gồm **4 kịch bản chuẩn PASS** và **10 kịch bản lỗi FAIL** tương ứng 10 lỗ hổng AES."
    )

    models_ready = (MODELS_DIR / "ml_models.joblib").exists() and (MODELS_DIR / "dl_models.pt").exists()
    if not models_ready:
        st.warning("⚠️ Cần huấn luyện 6 mô hình ở **Tab 2 (Track A)** trước khi chạy Pentest ở Track B.")
        return

    mode_tab1, mode_tab2 = st.tabs(
        [
            "🎯 Pentest 14 Hệ Thống Thực Tế (Socket Testbed)",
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
                with st.spinner(f"Đang khởi chạy Server mục tiêu & thực thi 9 bài test Pentest qua TCP Socket..."):
                    auditor = AESSystemPentestAuditor(models_dir=MODELS_DIR, output_dir=OUTPUT_DIR)
                    rep = auditor.audit_profile_in_testbed(selected_pid)
                    st.session_state["latest_audit_report"] = rep
                st.toast("Pentest hoàn tất! Đã cập nhật kết quả sang Track C.", icon="🛡️")

        with b_col2:
            if st.button("📊 Chạy Batch Pentest Toàn Bộ 14 Hệ Thống (4 PASS + 10 FAIL)", width="stretch"):
                with st.spinner("Đang Pentest tự động toàn bộ 14 hệ thống (4 PASS + 10 FAIL)..."):
                    auditor = AESSystemPentestAuditor(models_dir=MODELS_DIR, output_dir=OUTPUT_DIR)
                    batch_summary = auditor.audit_all_profiles()
                    st.session_state["batch_pentest_summary"] = batch_summary
                    if batch_summary.get("reports"):
                        st.session_state["latest_audit_report"] = batch_summary["reports"][-1]
                st.success(
                    f"Hoàn tất Batch Pentest 14 hệ thống! PASS/FAIL đúng: "
                    f"**{batch_summary['verdict_pass_fail_matches']}/{batch_summary['total_profiles_audited']}** | "
                    f"Phân loại đúng lớp lỗi: **{batch_summary['correct_detections']}/{batch_summary['total_profiles_audited']}**"
                )

        batch_summary = st.session_state.get("batch_pentest_summary") or _load_json_if_exists(
            REPORTS_DIR / "all_profiles_audit_summary.json"
        )
        if batch_summary and batch_summary.get("reports"):
            with st.expander("📋 Bảng Tổng Hợp Kết Quả Pentest 14 Hệ Thống (4 PASS + 10 FAIL)", expanded=True):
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
                            "Pentest AI": r["pentest_verdict"],
                            "Lớp Dự Đoán": det["consensus_class_name"],
                            "Confidence (%)": round(det["consensus_confidence"] * 100, 2),
                            "Checks PASS": f"{r['passed_checks_count']}/9",
                            "Khớp": "✅" if det["consensus_class_id"] == sp["expected_class_id"] else "⚠️",
                        }
                    )
                st.dataframe(pd.DataFrame(s_rows), width="stretch", hide_index=True, height=340)
                matrix_img = Path(batch_summary.get("summary_chart_path", ""))
                if matrix_img.exists():
                    st.image(str(matrix_img), width="stretch")

    with mode_tab2:
        st.markdown("Tùy chỉnh tham số cấu hình mật mã bất kỳ để xem **6 model Track A** đánh giá **PASS** hay **FAIL**:")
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
            with st.spinner("Đang thực thi mã hóa AES thực tế & chạy 6 mô hình ML/DL Track A..."):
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
        "Sau khi **Track B** hoàn tất Pentest, **Track C** đọc báo cáo telemetry và chẩn đoán từ Track A:  \n"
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
        c_sum2.success(f"**Trạng thái Pentest:** `PASS`")
    else:
        c_sum2.error(f"**Trạng thái Pentest:** `FAIL`")
    c_sum3.metric("Phân loại AI", det["consensus_class_name"].split("_", 2)[-1][:22])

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

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "🗂️ Track A: Dataset & 10 Lỗ Hổng AES",
            "🧠 Track A: Train & Test 6 Model ML/DL",
            "🛡️ Track B: Pentest Hệ Thống (PASS & FAIL)",
            "🤖 Track C: LLM Security Advisor (.env)",
        ]
    )

    with tab1:
        render_track_a_data_tab()
    with tab2:
        render_track_a_models_tab()
    with tab3:
        render_track_b_tab()
    with tab4:
        render_track_c_tab(env_cfg)


if __name__ == "__main__":
    main()
