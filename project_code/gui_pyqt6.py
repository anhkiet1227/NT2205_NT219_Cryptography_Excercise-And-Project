"""
PyQt6 Desktop GUI for the 3-Track AES & TLS Vulnerability Detection System:
  - Tab 1 (Track A - Data): Google Wycheproof & AES/TLS Telemetry Dataset Builder
  - Tab 2 (Track A - ML/DL): Train & Evaluate 3 ML + 3 DL Models + Interactive Chart Viewer
  - Tab 3 (Track B - Deployment): Live Local TLS/AES Server Testbed & Automated Vulnerability Auditor
  - Tab 4 (Track C - LLM Advisor): Standards-Grounded Vulnerability Explanation & Code Remediation
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import pandas as pd
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QPixmap, QColor
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "outputs"

from track_a_ml_dl.dataset_builder import (
    CLASS_DESCRIPTIONS,
    CLASS_LABELS,
    FEATURE_NAMES,
    build_full_dataset,
)
from track_a_ml_dl.trainer_evaluator import train_and_evaluate_all
from track_b_tls_deployment.tls_aes_server_and_auditor import (
    DEPLOYMENT_PROFILES,
    LocalCryptoTLSServer,
    TLSDeploymentAuditor,
)
from track_c_llm_advisor.llm_security_advisor import generate_vulnerability_advisory


class WorkerThread(QThread):
    """Generic background thread to run heavy ML/DL/Socket tasks without freezing the UI."""

    log_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(object)
    error_signal = pyqtSignal(str)

    def __init__(self, task_fn: Callable[..., Any], *args, **kwargs):
        super().__init__()
        self.task_fn = task_fn
        self.args = args
        self.kwargs = kwargs

    def run(self) -> None:
        try:
            self.kwargs["log_fn"] = lambda msg: self.log_signal.emit(str(msg))
            result = self.task_fn(*self.args, **self.kwargs)
            self.finished_signal.emit(result)
        except Exception as exc:
            tb = traceback.format_exc()
            self.error_signal.emit(f"{exc}\n\n{tb}")


class CryptoVulnerabilityMainWindow(QMainWindow):
    """Main PyQt6 Dashboard for Track A, Track B, and Track C."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle(
            "NT2205/NT219 — Hệ Thống Phát Hiện Lỗ Hổng AES & TLS Bằng ML/DL (Track A & B) + LLM Advisor (Track C)"
        )
        self.resize(1380, 880)

        self.active_server: Optional[LocalCryptoTLSServer] = None
        self.current_worker: Optional[WorkerThread] = None
        self.latest_audit_report: Optional[Dict[str, Any]] = None

        self._apply_modern_stylesheet()
        self._build_ui()
        self._preload_existing_artifacts()

    def _apply_modern_stylesheet(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow, QWidget {
                background-color: #f8fafc;
                color: #0f172a;
                font-family: 'Segoe UI', Arial, sans-serif;
                font-size: 10pt;
            }
            QTabWidget::pane {
                border: 1px solid #cbd5e1;
                border-radius: 6px;
                background: #ffffff;
            }
            QTabBar::tab {
                background: #e2e8f0;
                color: #334155;
                padding: 9px 18px;
                margin-right: 4px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-weight: bold;
            }
            QTabBar::tab:selected {
                background: #1d4ed8;
                color: #ffffff;
            }
            QGroupBox {
                font-weight: bold;
                border: 1px solid #cbd5e1;
                border-radius: 6px;
                margin-top: 10px;
                padding-top: 12px;
                background-color: #ffffff;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 6px;
                color: #1e3a8a;
            }
            QPushButton {
                background-color: #2563eb;
                color: #ffffff;
                border: none;
                border-radius: 5px;
                padding: 8px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1d4ed8;
            }
            QPushButton:disabled {
                background-color: #94a3b8;
            }
            QTableWidget {
                border: 1px solid #cbd5e1;
                gridline-color: #e2e8f0;
                background-color: #ffffff;
                selection-background-color: #dbeafe;
                selection-color: #0f172a;
            }
            QHeaderView::section {
                background-color: #f1f5f9;
                color: #1e293b;
                font-weight: bold;
                padding: 6px;
                border: 1px solid #cbd5e1;
            }
            QPlainTextEdit, QTextBrowser, QLineEdit, QComboBox, QSpinBox {
                border: 1px solid #cbd5e1;
                border-radius: 4px;
                padding: 5px;
                background-color: #ffffff;
            }
            """
        )

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)

        # Header Banner
        banner = QLabel(
            "HỆ THỐNG PHÁT HIỆN LỖ HỔNG TRIỂN KHAI AES & GIAO THỨC TLS BẰNG HỌC MÁY / HỌC SÂU VÀ LLM"
        )
        banner.setAlignment(Qt.AlignmentFlag.AlignCenter)
        banner.setStyleSheet(
            "background-color: #0f172a; color: #f8fafc; font-size: 13pt; font-weight: bold; "
            "padding: 10px; border-radius: 6px;"
        )
        main_layout.addWidget(banner)

        # Main Tabs
        self.tabs = QTabWidget()
        self.tab_data = QWidget()
        self.tab_train = QWidget()
        self.tab_audit = QWidget()
        self.tab_llm = QWidget()

        self.tabs.addTab(self.tab_data, "1. Track A: Dataset & Wycheproof")
        self.tabs.addTab(self.tab_train, "2. Track A: Huấn Luyện ML/DL & Biểu Đồ")
        self.tabs.addTab(self.tab_audit, "3. Track B: Triển Khai TLS/AES & Phát Hiện Lỗ Hổng")
        self.tabs.addTab(self.tab_llm, "4. Track C: LLM Phân Tích & Khuyến Nghị Vá Lỗi")

        self._init_tab_data()
        self._init_tab_train()
        self._init_tab_audit()
        self._init_tab_llm()

        main_layout.addWidget(self.tabs, stretch=1)

        # Global Activity Log
        log_group = QGroupBox("Nhật Ký Hoạt Động Hệ Thống (System Telemetry Log)")
        log_layout = QVBoxLayout(log_group)
        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setFont(QFont("Consolas", 9))
        self.log_box.setMaximumHeight(135)
        log_layout.addWidget(self.log_box)
        main_layout.addWidget(log_group)

    def log(self, msg: str) -> None:
        self.log_box.appendPlainText(msg)
        sb = self.log_box.verticalScrollBar()
        sb.setValue(sb.maximum())

    # =========================================================================
    # TAB 1: Track A — Dataset & Google Wycheproof Explorer
    # =========================================================================
    def _init_tab_data(self) -> None:
        layout = QVBoxLayout(self.tab_data)

        top_bar = QHBoxLayout()
        cfg_group = QGroupBox("Cấu Hình Sinh Dữ Liệu & Tích Hợp Google Wycheproof")
        form = QHBoxLayout(cfg_group)

        form.addWidget(QLabel("Số mẫu mỗi lớp (5 lớp):"))
        self.spin_samples = QSpinBox()
        self.spin_samples.setRange(100, 5000)
        self.spin_samples.setSingleStep(100)
        self.spin_samples.setValue(600)
        form.addWidget(self.spin_samples)

        form.addWidget(QLabel("Random Seed:"))
        self.spin_seed = QSpinBox()
        self.spin_seed.setRange(1, 99999)
        self.spin_seed.setValue(42)
        form.addWidget(self.spin_seed)

        self.btn_build_data = QPushButton("Tải Google Wycheproof & Xây Dựng Dataset")
        self.btn_build_data.clicked.connect(self._on_build_dataset)
        form.addWidget(self.btn_build_data)
        form.addStretch()
        top_bar.addWidget(cfg_group)
        layout.addLayout(top_bar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # Class & Wycheproof summary box
        info_group = QGroupBox("Thông Tin Bộ Dữ Liệu Chuẩn Google Wycheproof & 5 Lớp Lỗ Hổng AES/TLS")
        info_v = QVBoxLayout(info_group)
        self.txt_data_summary = QTextBrowser()
        info_v.addWidget(self.txt_data_summary)
        splitter.addWidget(info_group)

        # Sample preview table
        preview_group = QGroupBox("Bảng Xem Trước Vector Đặc Trưng Mật Mã (18 Cryptographic & Side-Channel Features)")
        prev_v = QVBoxLayout(preview_group)
        self.tbl_data_preview = QTableWidget()
        prev_v.addWidget(self.tbl_data_preview)
        splitter.addWidget(preview_group)

        splitter.setSizes([240, 360])
        layout.addWidget(splitter)

    def _on_build_dataset(self) -> None:
        self.btn_build_data.setEnabled(False)
        samples = self.spin_samples.value()
        seed = self.spin_seed.value()
        self.log(f"[Track A] Bắt đầu tải Google Wycheproof và tạo dataset ({samples} mẫu/lớp)...")

        self.current_worker = WorkerThread(
            build_full_dataset,
            data_dir=DATA_DIR,
            samples_per_class=samples,
            seed=seed,
        )
        self.current_worker.log_signal.connect(self.log)
        self.current_worker.finished_signal.connect(self._on_build_dataset_done)
        self.current_worker.error_signal.connect(self._on_worker_error)
        self.current_worker.start()

    def _on_build_dataset_done(self, meta: Dict[str, Any]) -> None:
        self.btn_build_data.setEnabled(True)
        self._render_dataset_meta(meta)
        self.log("[Track A] Xây dựng dataset hoàn tất!")

    def _render_dataset_meta(self, meta: Dict[str, Any]) -> None:
        wp = meta.get("wycheproof_summary", {})
        html = [
            f"<h3>Tổng quan Dataset Mật mã AES/TLS</h3>",
            f"<ul>",
            f"<li><b>Tổng số mẫu</b>: {meta.get('total_samples')} mẫu ({meta.get('samples_per_class')} mẫu / lớp)</li>",
            f"<li><b>Số đặc trưng dạng bảng (Tabular Features)</b>: {meta.get('num_features')} đặc trưng thống kê, IV/Nonce & TVLA timing</li>",
            f"<li><b>Độ dài chuỗi tín hiệu (1D Sequence Trace cho CNN/BiLSTM)</b>: {meta.get('seq_length')} bước thời gian</li>",
            f"<li><b>Google Wycheproof Test Vectors đã tích hợp</b>: <b>{wp.get('total_vectors', 0)}</b> vectors "
            f"(Valid: {wp.get('valid_vectors', 0)}, Invalid/Edge-Case: {wp.get('invalid_vectors', 0)}, Acceptable: {wp.get('acceptable_vectors', 0)})</li>",
            f"</ul>",
            f"<h4>Danh mục 5 Lớp Triển khai AES/TLS:</h4><ul>",
        ]
        for cid, desc in CLASS_DESCRIPTIONS.items():
            html.append(f"<li><b>Class {cid} ({CLASS_LABELS[cid]})</b>: {desc}</li>")
        html.append("</ul>")
        self.txt_data_summary.setHtml("".join(html))

        csv_path = Path(meta.get("csv_path", ""))
        if csv_path.exists():
            df = pd.read_csv(csv_path, nrows=35)
            cols = ["label", "class_name"] + FEATURE_NAMES
            df = df[cols]
            self.tbl_data_preview.setRowCount(len(df))
            self.tbl_data_preview.setColumnCount(len(cols))
            self.tbl_data_preview.setHorizontalHeaderLabels(cols)
            for r in range(len(df)):
                for c, col_name in enumerate(cols):
                    val = df.iloc[r, c]
                    txt = f"{val:.4f}" if isinstance(val, float) else str(val)
                    self.tbl_data_preview.setItem(r, c, QTableWidgetItem(txt))
            self.tbl_data_preview.resizeColumnsToContents()

    # =========================================================================
    # TAB 2: Track A — Train ML/DL Models & Interactive Chart Viewer
    # =========================================================================
    def _init_tab_train(self) -> None:
        layout = QVBoxLayout(self.tab_train)

        ctrl_group = QGroupBox("Huấn Luyện & Đánh Giá Mô Hình Học Máy (RF, HistGBDT, SVM) & Học Sâu (MLP, 1D-CNN, BiLSTM)")
        ctrl_h = QHBoxLayout(ctrl_group)

        ctrl_h.addWidget(QLabel("Số Epochs (DL):"))
        self.spin_epochs = QSpinBox()
        self.spin_epochs.setRange(5, 120)
        self.spin_epochs.setValue(28)
        ctrl_h.addWidget(self.spin_epochs)

        ctrl_h.addWidget(QLabel("Batch Size:"))
        self.spin_batch = QSpinBox()
        self.spin_batch.setRange(16, 256)
        self.spin_batch.setValue(64)
        ctrl_h.addWidget(self.spin_batch)

        self.btn_train_all = QPushButton("Huấn Luyện & Đánh Giá Toàn Bộ 6 Mô Hình (ML + DL)")
        self.btn_train_all.clicked.connect(self._on_train_models)
        ctrl_h.addWidget(self.btn_train_all)

        ctrl_h.addWidget(QLabel("Chọn Biểu Đồ Đánh Giá:"))
        self.combo_charts = QComboBox()
        self.combo_charts.setMinimumWidth(290)
        self.combo_charts.currentIndexChanged.connect(self._on_chart_selection_changed)
        ctrl_h.addWidget(self.combo_charts)

        ctrl_h.addStretch()
        layout.addWidget(ctrl_group)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Metrics Comparison Table
        tbl_group = QGroupBox("Bảng So Sánh Kết Quả Trên Tập Test (15% Held-out)")
        tbl_v = QVBoxLayout(tbl_group)
        self.tbl_model_metrics = QTableWidget()
        self.tbl_model_metrics.setColumnCount(7)
        self.tbl_model_metrics.setHorizontalHeaderLabels(
            ["Mô Hình", "Phân Loại", "Accuracy", "Precision", "Recall", "Macro-F1", "ROC-AUC"]
        )
        self.tbl_model_metrics.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tbl_v.addWidget(self.tbl_model_metrics)
        splitter.addWidget(tbl_group)

        # Right: High-Resolution Chart Display
        chart_group = QGroupBox("Trực Quan Hóa Kết Quả Đánh Giá (Charts)")
        chart_v = QVBoxLayout(chart_group)
        self.scroll_chart = QScrollArea()
        self.scroll_chart.setWidgetResizable(True)
        self.lbl_chart_view = QLabel("Hãy nhấn 'Huấn Luyện & Đánh Giá' để sinh các biểu đồ.")
        self.lbl_chart_view.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.scroll_chart.setWidget(self.lbl_chart_view)
        chart_v.addWidget(self.scroll_chart)
        splitter.addWidget(chart_group)

        splitter.setSizes([520, 820])
        layout.addWidget(splitter)

    def _on_train_models(self) -> None:
        self.btn_train_all.setEnabled(False)
        epochs = self.spin_epochs.value()
        batch_size = self.spin_batch.value()
        seed = self.spin_seed.value()

        npz_path = DATA_DIR / "processed" / "aes_tls_dataset_tensors.npz"
        if not npz_path.exists():
            self.log("[Track A] Chưa có dataset, tự động xây dựng dataset trước khi train...")
            build_full_dataset(DATA_DIR, samples_per_class=self.spin_samples.value(), seed=seed, log_fn=self.log)

        self.current_worker = WorkerThread(
            train_and_evaluate_all,
            data_dir=DATA_DIR,
            output_dir=OUTPUT_DIR,
            epochs=epochs,
            batch_size=batch_size,
            seed=seed,
        )
        self.current_worker.log_signal.connect(self.log)
        self.current_worker.finished_signal.connect(self._on_train_models_done)
        self.current_worker.error_signal.connect(self._on_worker_error)
        self.current_worker.start()

    def _on_train_models_done(self, summary: Dict[str, Any]) -> None:
        self.btn_train_all.setEnabled(True)
        self._render_training_summary(summary)
        self.log("[Track A] Huấn luyện & xuất biểu đồ hoàn tất!")

    def _render_training_summary(self, summary: Dict[str, Any]) -> None:
        models = summary.get("models", {})
        self.tbl_model_metrics.setRowCount(len(models))
        for row_idx, (mname, mres) in enumerate(models.items()):
            vals = [
                mname,
                mres.get("type", ""),
                f"{mres.get('accuracy', 0)*100:.2f}%",
                f"{mres.get('macro_precision', 0)*100:.2f}%",
                f"{mres.get('macro_recall', 0)*100:.2f}%",
                f"{mres.get('macro_f1', 0)*100:.2f}%",
                f"{mres.get('roc_auc', 0):.4f}",
            ]
            for col_idx, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if mname in (summary.get("best_ml_model"), summary.get("best_dl_model")):
                    item.setBackground(QColor("#dcfce7"))
                self.tbl_model_metrics.setItem(row_idx, col_idx, item)

        self.combo_charts.blockSignals(True)
        self.combo_charts.clear()
        chart_titles = {
            "model_comparison": "1. So sánh hiệu năng 6 mô hình ML vs DL",
            "confusion_matrices": "2. Ma trận nhầm lẫn (Confusion Matrices)",
            "roc_curves": "3. Đường cong ROC-AUC đa lớp",
            "dl_training_curves": "4. Đồ thị Loss & Accuracy quá trình huấn luyện DL",
            "feature_importance_tvla": "5. Độ quan trọng đặc trưng & Kiểm định kênh kề TVLA",
        }
        for key, path_str in summary.get("chart_paths", {}).items():
            if Path(path_str).exists():
                self.combo_charts.addItem(chart_titles.get(key, key), path_str)
        self.combo_charts.blockSignals(False)

        if self.combo_charts.count() > 0:
            self._on_chart_selection_changed(0)

    def _on_chart_selection_changed(self, idx: int) -> None:
        if idx < 0:
            return
        path_str = self.combo_charts.itemData(idx)
        if path_str and Path(path_str).exists():
            pix = QPixmap(path_str)
            scaled = pix.scaled(
                self.scroll_chart.viewport().width() - 25,
                self.scroll_chart.viewport().height() - 25,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self.lbl_chart_view.setPixmap(scaled)

    # =========================================================================
    # TAB 3: Track B — Live TLS/AES Server Deployment & Vulnerability Auditor
    # =========================================================================
    def _init_tab_audit(self) -> None:
        layout = QVBoxLayout(self.tab_audit)

        ctrl_group = QGroupBox("Triển Khai Local TLS/AES Server & Kiểm Định Lỗ Hổng Trực Tiếp (Track B)")
        ctrl_h = QHBoxLayout(ctrl_group)

        ctrl_h.addWidget(QLabel("Kịch bản triển khai Server (Profile):"))
        self.combo_profile = QComboBox()
        for pid, pinfo in DEPLOYMENT_PROFILES.items():
            self.combo_profile.addItem(f"Profile {pid}: {pinfo['name']} ({pinfo['cipher_suite']})", pid)
        ctrl_h.addWidget(self.combo_profile)

        self.btn_toggle_server = QPushButton("Bật Local TLS/AES Server")
        self.btn_toggle_server.setStyleSheet("background-color: #059669;")
        self.btn_toggle_server.clicked.connect(self._on_toggle_live_server)
        ctrl_h.addWidget(self.btn_toggle_server)

        self.btn_audit_single = QPushButton("Kiểm Định Kịch Bản Đang Chọn")
        self.btn_audit_single.clicked.connect(self._on_audit_selected_profile)
        ctrl_h.addWidget(self.btn_audit_single)

        self.btn_audit_all = QPushButton("Kiểm Định Tự Động Cả 5 Kịch Bản")
        self.btn_audit_all.setStyleSheet("background-color: #7c3aed;")
        self.btn_audit_all.clicked.connect(self._on_audit_all_profiles)
        ctrl_h.addWidget(self.btn_audit_all)

        layout.addWidget(ctrl_group)

        # Verdict Banner
        self.lbl_verdict = QLabel("Trạng thái: Chưa chạy kiểm định Track B.")
        self.lbl_verdict.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_verdict.setStyleSheet(
            "background-color: #e2e8f0; color: #1e293b; font-size: 11pt; font-weight: bold; "
            "padding: 8px; border-radius: 5px;"
        )
        layout.addWidget(self.lbl_verdict)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left pane: Server Code + Model Votes + Telemetry Table
        left_widget = QWidget()
        left_v = QVBoxLayout(left_widget)
        left_v.setContentsMargins(0, 0, 0, 0)

        code_group = QGroupBox("Cấu Hình & Đoạn Mã Triển Khai Trên Server")
        code_v = QVBoxLayout(code_group)
        self.txt_server_code = QPlainTextEdit()
        self.txt_server_code.setReadOnly(True)
        self.txt_server_code.setFont(QFont("Consolas", 9))
        self.txt_server_code.setMaximumHeight(115)
        code_v.addWidget(self.txt_server_code)
        left_v.addWidget(code_group)

        votes_group = QGroupBox("Kết Quả Biểu Quyết Của 6 Mô Hình ML/DL (Track A Inference)")
        votes_v = QVBoxLayout(votes_group)
        self.tbl_audit_votes = QTableWidget()
        self.tbl_audit_votes.setColumnCount(3)
        self.tbl_audit_votes.setHorizontalHeaderLabels(["Mô Hình (Track A)", "Lớp Lỗ Hổng Dự Đoán", "Độ Tự Tin"])
        self.tbl_audit_votes.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        votes_v.addWidget(self.tbl_audit_votes)
        left_v.addWidget(votes_group)

        feat_group = QGroupBox("18 Chỉ Số Telemetry Mật Mã & Kênh Kề Thu Thập Từ Server")
        feat_v = QVBoxLayout(feat_group)
        self.tbl_audit_features = QTableWidget()
        self.tbl_audit_features.setColumnCount(2)
        self.tbl_audit_features.setHorizontalHeaderLabels(["Đặc Trưng Mật Mã (Feature)", "Giá Trị Đo Đạc"])
        self.tbl_audit_features.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        feat_v.addWidget(self.tbl_audit_features)
        left_v.addWidget(feat_group)

        splitter.addWidget(left_widget)

        # Right pane: Track B Live Diagnostic Chart
        right_group = QGroupBox("Biểu Đồ Chẩn Đoán Triển Khai Thực Tế (Track B Telemetry & Detection Chart)")
        right_v = QVBoxLayout(right_group)
        self.scroll_audit_chart = QScrollArea()
        self.scroll_audit_chart.setWidgetResizable(True)
        self.lbl_audit_chart = QLabel("Biểu đồ chẩn đoán Track B sẽ hiển thị tại đây sau khi quét.")
        self.lbl_audit_chart.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.scroll_audit_chart.setWidget(self.lbl_audit_chart)
        right_v.addWidget(self.scroll_audit_chart)
        splitter.addWidget(right_group)

        splitter.setSizes([540, 800])
        layout.addWidget(splitter, stretch=1)

    def _on_toggle_live_server(self) -> None:
        if self.active_server is None:
            pid = int(self.combo_profile.currentData())
            self.active_server = LocalCryptoTLSServer(profile_id=pid)
            port = self.active_server.start()
            prof = DEPLOYMENT_PROFILES[pid]
            self.btn_toggle_server.setText(f"Tắt Server (Đang chạy 127.0.0.1:{port})")
            self.btn_toggle_server.setStyleSheet("background-color: #dc2626;")
            self.txt_server_code.setPlainText(
                f"Endpoint: 127.0.0.1:{port} | Protocol: {prof['protocol']} | CipherSuite: {prof['cipher_suite']}\n"
                f"CWE: {prof['cwe_id']}\n\n{prof['code_snippet']}"
            )
            self.log(f"[Track B] Đã khởi chạy Local TLS/AES Server (Profile {pid}: {prof['name']}) tại 127.0.0.1:{port}")
        else:
            self.active_server.stop()
            self.active_server = None
            self.btn_toggle_server.setText("Bật Local TLS/AES Server")
            self.btn_toggle_server.setStyleSheet("background-color: #059669;")
            self.log("[Track B] Đã dừng Local TLS/AES Server.")

    def _ensure_models_ready(self) -> bool:
        models_dir = OUTPUT_DIR / "saved_models"
        if not (models_dir / "ml_models.joblib").exists() or not (models_dir / "dl_models.pt").exists():
            QMessageBox.information(
                self,
                "Cần huấn luyện Track A trước",
                "Chưa tìm thấy trọng số model ở Track A. Hệ thống sẽ chuyển sang Tab 2 để huấn luyện trước.",
            )
            self.tabs.setCurrentIndex(1)
            self._on_train_models()
            return False
        return True

    def _on_audit_selected_profile(self) -> None:
        if not self._ensure_models_ready():
            return
        pid = int(self.combo_profile.currentData())
        auditor = TLSDeploymentAuditor(models_dir=OUTPUT_DIR / "saved_models", output_dir=OUTPUT_DIR)

        if self.active_server is not None and self.active_server.profile_id == pid:
            rep = auditor.audit_live_server("127.0.0.1", self.active_server.port, log_fn=self.log)
        else:
            rep = auditor.audit_profile_in_testbed(pid, log_fn=self.log)

        self._render_audit_report(rep)

    def _on_audit_all_profiles(self) -> None:
        if not self._ensure_models_ready():
            return
        self.btn_audit_all.setEnabled(False)
        auditor = TLSDeploymentAuditor(models_dir=OUTPUT_DIR / "saved_models", output_dir=OUTPUT_DIR)
        self.current_worker = WorkerThread(auditor.audit_all_profiles)
        self.current_worker.log_signal.connect(self.log)
        self.current_worker.finished_signal.connect(self._on_audit_all_done)
        self.current_worker.error_signal.connect(self._on_worker_error)
        self.current_worker.start()

    def _on_audit_all_done(self, summary: Dict[str, Any]) -> None:
        self.btn_audit_all.setEnabled(True)
        reports = summary.get("reports", [])
        if reports:
            # Show the last vulnerable report details + matrix chart
            self._render_audit_report(reports[-1])
        cpath = summary.get("summary_chart_path", "")
        if cpath and Path(cpath).exists():
            pix = QPixmap(cpath)
            scaled = pix.scaled(
                self.scroll_audit_chart.viewport().width() - 25,
                self.scroll_audit_chart.viewport().height() - 25,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self.lbl_audit_chart.setPixmap(scaled)
        self.lbl_verdict.setText(
            f"Đã kiểm định toàn bộ 5 Kịch bản TLS/AES: Phát hiện chính xác {summary['correct_detections']}/{summary['total_profiles_audited']} kịch bản!"
        )
        self.lbl_verdict.setStyleSheet(
            "background-color: #1e3a8a; color: #ffffff; font-size: 11pt; font-weight: bold; padding: 8px; border-radius: 5px;"
        )

    def _render_audit_report(self, rep: Dict[str, Any]) -> None:
        self.latest_audit_report = rep
        prof = rep["server_profile"]
        det = rep["track_a_detection"]
        feat = rep["telemetry_features"]

        self.txt_server_code.setPlainText(
            f"Endpoint: {rep['endpoint']} | Protocol: {prof['protocol']} | CipherSuite: {prof['cipher_suite']}\n"
            f"CWE: {prof['cwe_id']}\n\n{prof['code_snippet']}"
        )

        is_vuln = det["is_vulnerable"]
        if is_vuln:
            self.lbl_verdict.setText(
                f"CẢNH BÁO LỖ HỔNG: Phát hiện [{det['consensus_class_name']}] — "
                f"Độ tự tin Ensemble: {det['consensus_confidence']*100:.2f}% | {rep['detected_class_description']}"
            )
            self.lbl_verdict.setStyleSheet(
                "background-color: #dc2626; color: #ffffff; font-size: 11pt; font-weight: bold; padding: 8px; border-radius: 5px;"
            )
        else:
            self.lbl_verdict.setText(
                f"AN TOÀN (SECURE): [{det['consensus_class_name']}] — "
                f"Độ tự tin Ensemble: {det['consensus_confidence']*100:.2f}% | {rep['detected_class_description']}"
            )
            self.lbl_verdict.setStyleSheet(
                "background-color: #059669; color: #ffffff; font-size: 11pt; font-weight: bold; padding: 8px; border-radius: 5px;"
            )

        # Populate Model Votes table
        mp = det["model_predictions"]
        self.tbl_audit_votes.setRowCount(len(mp))
        for r, (mname, minfo) in enumerate(mp.items()):
            self.tbl_audit_votes.setItem(r, 0, QTableWidgetItem(mname))
            self.tbl_audit_votes.setItem(r, 1, QTableWidgetItem(minfo["predicted_class_name"]))
            self.tbl_audit_votes.setItem(r, 2, QTableWidgetItem(f"{minfo['confidence']*100:.2f}%"))

        # Populate Telemetry Features table
        self.tbl_audit_features.setRowCount(len(feat))
        for r, (fname, fval) in enumerate(feat.items()):
            self.tbl_audit_features.setItem(r, 0, QTableWidgetItem(fname))
            self.tbl_audit_features.setItem(r, 1, QTableWidgetItem(str(fval)))

        cpath = rep.get("diagnostic_chart_path", "")
        if cpath and Path(cpath).exists():
            pix = QPixmap(cpath)
            scaled = pix.scaled(
                self.scroll_audit_chart.viewport().width() - 25,
                self.scroll_audit_chart.viewport().height() - 25,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self.lbl_audit_chart.setPixmap(scaled)

    # =========================================================================
    # TAB 4: Track C — LLM Cryptographic Security Advisor
    # =========================================================================
    def _init_tab_llm(self) -> None:
        layout = QVBoxLayout(self.tab_llm)

        ctrl_group = QGroupBox("Cấu Hình Track C: LLM Phân Tích Lỗ Hổng & Đưa Ra Khuyến Nghị Vá Lỗi")
        ctrl_h = QHBoxLayout(ctrl_group)

        ctrl_h.addWidget(QLabel("Engine Phân Tích:"))
        self.combo_llm_provider = QComboBox()
        self.combo_llm_provider.addItem("Auto (Gemini API nếu có key / Built-in NIST-RFC-CWE Expert Engine)", "auto")
        self.combo_llm_provider.addItem("Google Gemini API", "gemini")
        self.combo_llm_provider.addItem("OpenAI Compatible API", "openai")
        self.combo_llm_provider.addItem("Local Ollama (http://127.0.0.1:11434)", "ollama")
        self.combo_llm_provider.addItem("Built-in NIST/RFC/CWE Cryptographic Expert Engine", "expert_kb")
        ctrl_h.addWidget(self.combo_llm_provider)

        ctrl_h.addWidget(QLabel("API Key (Tùy chọn):"))
        self.edit_api_key = QLineEdit()
        self.edit_api_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit_api_key.setPlaceholderText("Để trống nếu dùng biến môi trường hoặc Expert Engine...")
        ctrl_h.addWidget(self.edit_api_key)

        self.btn_run_llm = QPushButton("Phân Tích Báo Cáo Track B & Sinh Khuyến Nghị (Track C)")
        self.btn_run_llm.clicked.connect(self._on_run_track_c)
        ctrl_h.addWidget(self.btn_run_llm)

        layout.addWidget(ctrl_group)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        prompt_group = QGroupBox("Structured Prompt Gửi Tới LLM (Tự Động Trích Xuất Từ Track A & Track B)")
        p_v = QVBoxLayout(prompt_group)
        self.txt_llm_prompt = QPlainTextEdit()
        self.txt_llm_prompt.setReadOnly(True)
        self.txt_llm_prompt.setFont(QFont("Consolas", 9))
        p_v.addWidget(self.txt_llm_prompt)
        splitter.addWidget(prompt_group)

        adv_group = QGroupBox("Báo Cáo Chẩn Đoán Lỗ Hổng, CWE/NIST Mapping & Code Vá Lỗi (Track C Output)")
        a_v = QVBoxLayout(adv_group)
        self.txt_llm_output = QTextBrowser()
        self.txt_llm_output.setOpenExternalLinks(True)
        a_v.addWidget(self.txt_llm_output)
        splitter.addWidget(adv_group)

        splitter.setSizes([460, 880])
        layout.addWidget(splitter, stretch=1)

    def _on_run_track_c(self) -> None:
        if self.latest_audit_report is None:
            latest_file = OUTPUT_DIR / "reports" / "latest_audit_report.json"
            if latest_file.exists():
                self.latest_audit_report = json.loads(latest_file.read_text(encoding="utf-8"))
            else:
                QMessageBox.warning(
                    self,
                    "Chưa có báo cáo từ Track B",
                    "Hãy chạy kiểm định ít nhất 1 kịch bản ở Tab 3 (Track B) trước khi gọi Track C.",
                )
                self.tabs.setCurrentIndex(2)
                return

        res = generate_vulnerability_advisory(
            audit_report=self.latest_audit_report,
            output_dir=OUTPUT_DIR,
            provider=str(self.combo_llm_provider.currentData()),
            api_key=self.edit_api_key.text(),
            log_fn=self.log,
        )
        self.txt_llm_prompt.setPlainText(res["prompt"])
        self.txt_llm_output.setMarkdown(res["advisory_markdown"])

    # =========================================================================
    # Preload Existing Artifacts if already generated
    # =========================================================================
    def _preload_existing_artifacts(self) -> None:
        meta_path = DATA_DIR / "processed" / "dataset_metadata.json"
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                self._render_dataset_meta(meta)
            except Exception:
                pass

        eval_path = OUTPUT_DIR / "saved_models" / "evaluation_summary.json"
        if eval_path.exists():
            try:
                summary = json.loads(eval_path.read_text(encoding="utf-8"))
                self._render_training_summary(summary)
            except Exception:
                pass

        audit_path = OUTPUT_DIR / "reports" / "latest_audit_report.json"
        if audit_path.exists():
            try:
                rep = json.loads(audit_path.read_text(encoding="utf-8"))
                self._render_audit_report(rep)
            except Exception:
                pass

        adv_path = OUTPUT_DIR / "reports" / "latest_track_c_advisory.md"
        if adv_path.exists():
            try:
                self.txt_llm_output.setMarkdown(adv_path.read_text(encoding="utf-8"))
            except Exception:
                pass

    def _on_worker_error(self, err_msg: str) -> None:
        self.btn_build_data.setEnabled(True)
        self.btn_train_all.setEnabled(True)
        self.btn_audit_all.setEnabled(True)
        self.log(f"[ERROR] {err_msg}")
        QMessageBox.critical(self, "Lỗi Thực Thi", err_msg[:800])

    def closeEvent(self, event) -> None:
        if self.active_server is not None:
            self.active_server.stop()
        super().closeEvent(event)


def launch_gui() -> None:
    app = QApplication(sys.argv)
    win = CryptoVulnerabilityMainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    launch_gui()

