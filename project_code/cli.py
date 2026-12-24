"""
Unified CLI for the 3-Track AES Vulnerability & System Pentest Platform:
  - Track A: Dataset (Google Wycheproof + 10 Most Common AES Vulns + 1 PASS Baseline) & ML/DL Training
  - Track B: Multi-Context System Pentest (14 Targets: 4 PASS + 10 FAIL)
  - Track C: Lightweight LLM Security Advisor (Google AI Studio `.env` + Built-in Expert Engine)
  - Web GUI: Streamlit Dashboard (`app.py`)

Usage examples:
  python project_code/cli.py all
  python project_code/cli.py build-data --samples-per-class 400
  python project_code/cli.py train --epochs 24
  python project_code/cli.py audit --profile all
  python project_code/cli.py advise --provider auto
  python project_code/cli.py gui
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "outputs"

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from track_a_ml_dl.dataset_builder import build_full_dataset
from track_a_ml_dl.measured_dataset import build_measured_dataset
from track_a_ml_dl.trainer_evaluator import resolve_dataset_path, train_and_evaluate_all
from track_b_pentest.pentest_aes_server_and_auditor import (
    AESSystemPentestAuditor,
    PENTEST_TARGETS,
)
from track_c_llm_advisor.llm_security_advisor import generate_vulnerability_advisory


def cmd_build_data(args: argparse.Namespace) -> None:
    if args.dataset == "measured":
        print("=" * 82)
        print(" [TRACK A - STEP 1] ĐO DATASET TỪ SERVICE AES HỘP ĐEN (127.0.0.1)")
        print("=" * 82)
        meta = build_measured_dataset(DATA_DIR, samples_per_class=args.measured_per_class, seed=args.seed)
        print(f" -> {meta['total_samples']} mẫu đo thật, {meta['total_requests']:,} request, {meta['elapsed_s']} s")
        return
    print("=" * 82)
    print(" [TRACK A - STEP 1] TẢI GOOGLE WYCHEPROOF & XÂY DỰNG DATASET 10 LỖ HỔNG AES (+1 PASS)")
    print("=" * 82)
    meta = build_full_dataset(
        data_dir=DATA_DIR,
        samples_per_class=args.samples_per_class,
        seed=args.seed,
    )
    print(
        f" -> Tổng số mẫu dữ liệu: {meta['total_samples']} "
        f"({meta['num_classes']} lớp, {meta['num_features']} đặc trưng + chuỗi {meta['seq_length']}-step)"
    )
    print(f" -> Tổng số Google Wycheproof Test Vectors đã tích hợp: {meta['wycheproof_summary']['total_vectors']}")


def cmd_train(args: argparse.Namespace) -> None:
    print("\n" + "=" * 82)
    print(" [TRACK A - STEP 2] HUẤN LUYỆN & KIỂM THỬ 6 MÔ HÌNH ML / DL (11 LỚP)")
    print("=" * 82)
    npz_path = resolve_dataset_path(DATA_DIR, args.dataset)
    if not npz_path.exists():
        cmd_build_data(args)

    summary = train_and_evaluate_all(
        data_dir=DATA_DIR,
        output_dir=OUTPUT_DIR,
        epochs=args.epochs,
        batch_size=args.batch_size,
        seed=args.seed,
        dataset=args.dataset,
    )
    print("\n--- TÓM TẮT KẾT QUẢ ĐÁNH GIÁ TRÊN TẬP TEST ---")
    print(f"{'Model Name':<28} | {'Type':<17} | {'Accuracy':<10} | {'Macro-F1':<10} | {'ROC-AUC':<8}")
    print("-" * 82)
    for mname, mres in summary["models"].items():
        print(
            f"{mname:<28} | {mres['type']:<17} | "
            f"{mres['accuracy']*100:>8.2f}% | {mres['macro_f1']*100:>8.2f}% | {mres['roc_auc']:>7.4f}"
        )
    print("-" * 82)
    print(f" -> Best ML Model : {summary['best_ml_model']}")
    print(f" -> Best DL Model : {summary['best_dl_model']}")
    print(f" -> Các model đã lưu tại  : {OUTPUT_DIR / 'saved_models'}")
    print(f" -> Các biểu đồ đã xuất tại: {OUTPUT_DIR / 'charts'}")


def cmd_audit(args: argparse.Namespace) -> None:
    print("\n" + "=" * 82)
    print(" [TRACK B] ỨNG DỤNG MODEL VÀO PENTEST HỆ THỐNG ĐA NGỮ CẢNH (PASS & FAIL)")
    print("=" * 82)
    models_dir = OUTPUT_DIR / "saved_models"
    if not (models_dir / "ml_models.joblib").exists() or not (models_dir / "dl_models.pt").exists():
        print("[!] Chưa tìm thấy trọng số model Track A. Tiến hành huấn luyện trước...")
        cmd_train(args)

    auditor = AESSystemPentestAuditor(models_dir=models_dir, output_dir=OUTPUT_DIR)
    if args.profile == "all":
        summary = auditor.audit_all_profiles()
        print(
            f"\n -> Độ chính xác PASS/FAIL trên {summary['total_profiles_audited']} hệ thống: "
            f"{summary['verdict_pass_fail_matches']}/{summary['total_profiles_audited']}"
        )
        print(
            f" -> Độ chính xác phân loại đúng lớp lỗ hổng: "
            f"{summary['correct_detections']}/{summary['total_profiles_audited']}"
        )
        print(f" -> Biểu đồ ma trận Track B: {summary['summary_chart_path']}")
    else:
        pid = int(args.profile)
        if pid not in PENTEST_TARGETS:
            raise ValueError(f"Profile/Target ID phải nằm trong 0..{len(PENTEST_TARGETS)-1}, nhận được: {pid}")
        rep = auditor.audit_profile_in_testbed(pid)
        print(f" -> Biểu đồ chẩn đoán: {rep['diagnostic_chart_path']}")


def cmd_advise(args: argparse.Namespace) -> None:
    print("\n" + "=" * 82)
    print(" [TRACK C] LLM SECURITY ADVISOR PHÂN TÍCH KẾT QUẢ PENTEST (.env / EXPERT ENGINE)")
    print("=" * 82)
    report_path = OUTPUT_DIR / "reports" / "latest_audit_report.json"
    if not report_path.exists():
        print("[!] Chưa có báo cáo từ Track B. Chạy thử trên Target 04 (AES-ECB FAIL)...")
        args.profile = "4"
        cmd_audit(args)

    audit_report = json.loads(report_path.read_text(encoding="utf-8"))
    res = generate_vulnerability_advisory(
        audit_report=audit_report,
        output_dir=OUTPUT_DIR,
        provider=args.provider,
        api_key=args.api_key,
        model_name=args.model_name,
    )
    print(f" -> Engine sử dụng : {res['engine_used']}")
    if res.get("fallback_reason"):
        print(f" -> Ghi chú        : {res['fallback_reason']}")
    print(f" -> Báo cáo Markdown: {res['advisory_path']}")


def cmd_gui() -> None:
    app_path = BASE_DIR / "app.py"
    print(f"Đang khởi chạy giao diện Streamlit tại: {app_path}")
    subprocess.run([sys.executable, "-m", "streamlit", "run", str(app_path)], check=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hệ thống Phân tích & Pentest Lỗ Hổng AES 3-Track (Track A ML/DL, Track B Pentest, Track C LLM Advisor)"
    )
    sub = parser.add_subparsers(dest="command")

    def add_common_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--samples-per-class", type=int, default=400, help="Số mẫu mỗi lớp (mặc định: 400 -> 4400 mẫu)")
        p.add_argument("--epochs", type=int, default=24, help="Số epochs cho các mô hình Deep Learning")
        p.add_argument("--batch-size", type=int, default=64, help="Batch size cho Deep Learning")
        p.add_argument("--seed", type=int, default=42, help="Random seed")
        p.add_argument("--dataset", choices=["measured", "synthetic"], default="measured",
                       help="measured: đo từ service hộp đen (mặc định); synthetic: dataset giả lập cũ")
        p.add_argument("--measured-per-class", type=int, default=200, help="Số service mỗi lớp khi đo dataset")
        p.add_argument("--rebuild", action="store_true", help="Lệnh all: đo lại dataset dù đã có")
        p.add_argument("--profile", type=str, default="all", help="Target ID cần pentest (0..13 hoặc 'all')")
        p.add_argument("--provider", type=str, default="auto", choices=["auto", "gemini", "openai", "ollama", "expert_kb"])
        p.add_argument("--api-key", type=str, default="", help="API Key cho Gemini/OpenAI (tùy chọn, ưu tiên .env)")
        p.add_argument("--model-name", type=str, default="", help="Tên model LLM (mặc định: gemini-3.1-flash-lite)")

    for sub_name in ("build-data", "train", "audit", "advise", "all", "gui"):
        sp = sub.add_parser(sub_name)
        add_common_args(sp)

    args = parser.parse_args()
    if not args.command:
        args.command = "all"
        args.samples_per_class = 400
        args.epochs = 24
        args.batch_size = 64
        args.seed = 42
        args.profile = "all"
        args.provider = "auto"
        args.api_key = ""
        args.model_name = ""
        args.dataset = "measured"
        args.measured_per_class = 200
        args.rebuild = False

    if args.command == "build-data":
        cmd_build_data(args)
    elif args.command == "train":
        cmd_train(args)
    elif args.command == "audit":
        cmd_audit(args)
    elif args.command == "advise":
        cmd_advise(args)
    elif args.command == "gui":
        cmd_gui()
    elif args.command == "all":
        if args.rebuild or args.dataset == "synthetic" or not resolve_dataset_path(DATA_DIR, args.dataset).exists():
            cmd_build_data(args)
        cmd_train(args)
        cmd_audit(args)
        cmd_advise(args)


if __name__ == "__main__":
    main()
