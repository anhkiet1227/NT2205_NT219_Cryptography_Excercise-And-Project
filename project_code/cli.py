"""
Unified CLI for the AES & TLS Vulnerability Detection System (Track A -> Track B -> Track C).
Usage examples:
  python cli.py all
  python cli.py build-data --samples-per-class 600
  python cli.py train --epochs 28
  python cli.py audit --profile all
  python cli.py advise --provider auto
  python cli.py gui
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "outputs"

from track_a_ml_dl.dataset_builder import build_full_dataset, CLASS_LABELS
from track_a_ml_dl.trainer_evaluator import train_and_evaluate_all
from track_b_tls_deployment.tls_aes_server_and_auditor import TLSDeploymentAuditor, DEPLOYMENT_PROFILES
from track_c_llm_advisor.llm_security_advisor import generate_vulnerability_advisory


def cmd_build_data(args: argparse.Namespace) -> None:
    print("=" * 78)
    print(" [TRACK A - STEP 1] TẢI GOOGLE WYCHEPROOF & XÂY DỰNG DATASET MẬT MÃ AES/TLS")
    print("=" * 78)
    meta = build_full_dataset(
        data_dir=DATA_DIR,
        samples_per_class=args.samples_per_class,
        seed=args.seed,
    )
    print(f" -> Tổng số mẫu dữ liệu: {meta['total_samples']} ({meta['num_features']} đặc trưng + chuỗi 64-step)")
    print(f" -> Tổng số Google Wycheproof Test Vectors đã tích hợp: {meta['wycheproof_summary']['total_vectors']}")


def cmd_train(args: argparse.Namespace) -> None:
    print("\n" + "=" * 78)
    print(" [TRACK A - STEP 2] HUẤN LUYỆN & ĐÁNH GIÁ MÔ HÌNH ML / DL")
    print("=" * 78)
    npz_path = DATA_DIR / "processed" / "aes_tls_dataset_tensors.npz"
    if not npz_path.exists():
        cmd_build_data(args)

    summary = train_and_evaluate_all(
        data_dir=DATA_DIR,
        output_dir=OUTPUT_DIR,
        epochs=args.epochs,
        batch_size=args.batch_size,
        seed=args.seed,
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
    print(f" -> Các biểu đồ đã xuất tại: {OUTPUT_DIR / 'charts'}")


def cmd_audit(args: argparse.Namespace) -> None:
    print("\n" + "=" * 78)
    print(" [TRACK B] TRIỂN KHAI LOCAL TLS/AES SERVER & KIỂM ĐỊNH LỖ HỔNG BẰNG MODEL TRACK A")
    print("=" * 78)
    models_dir = OUTPUT_DIR / "saved_models"
    if not (models_dir / "ml_models.joblib").exists() or not (models_dir / "dl_models.pt").exists():
        print("[!] Chưa tìm thấy trọng số model Track A. Tiến hành huấn luyện trước...")
        cmd_train(args)

    auditor = TLSDeploymentAuditor(models_dir=models_dir, output_dir=OUTPUT_DIR)
    if args.profile == "all":
        summary = auditor.audit_all_profiles()
        print(
            f"\n -> Độ chính xác phát hiện trên 5 kịch bản triển khai thực tế: "
            f"{summary['correct_detections']}/{summary['total_profiles_audited']}"
        )
        print(f" -> Biểu đồ ma trận Track B: {summary['summary_chart_path']}")
    else:
        pid = int(args.profile)
        rep = auditor.audit_profile_in_testbed(pid)
        print(f" -> Biểu đồ chẩn đoán: {rep['diagnostic_chart_path']}")


def cmd_advise(args: argparse.Namespace) -> None:
    print("\n" + "=" * 78)
    print(" [TRACK C] CHẨN ĐOÁN LỖ HỔNG & KHUYẾN NGHỊ VÁ LỖI BẰNG LLM / EXPERT ENGINE")
    print("=" * 78)
    report_path = OUTPUT_DIR / "reports" / "latest_audit_report.json"
    if not report_path.exists():
        print("[!] Chưa có báo cáo từ Track B. Tiến hành chạy Track B trên kịch bản lỗ hổng mẫu (Profile 3)...")
        args.profile = "3"
        cmd_audit(args)

    audit_report = json.loads(report_path.read_text(encoding="utf-8"))
    res = generate_vulnerability_advisory(
        audit_report=audit_report,
        output_dir=OUTPUT_DIR,
        provider=args.provider,
        api_key=args.api_key,
        model_name=args.model_name,
    )
    print(f" -> Engine sử dụng: {res['engine_used']}")
    print(f" -> Báo cáo Markdown: {res['advisory_path']}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hệ thống Phát hiện Lỗ hổng AES/TLS bằng ML/DL (Track A), Kiểm định Triển khai (Track B) & LLM Khuyến nghị (Track C)"
    )
    sub = parser.add_subparsers(dest="command")

    # Common arguments helper
    def add_common_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--samples-per-class", type=int, default=600, help="Số mẫu mỗi lớp (mặc định: 600 -> 3000 mẫu)")
        p.add_argument("--epochs", type=int, default=28, help="Số epochs cho các mô hình Deep Learning")
        p.add_argument("--batch-size", type=int, default=64, help="Batch size cho Deep Learning")
        p.add_argument("--seed", type=int, default=42, help="Random seed")
        p.add_argument("--profile", type=str, default="all", help="Profile triển khai cần kiểm định (0..4 hoặc 'all')")
        p.add_argument("--provider", type=str, default="auto", choices=["auto", "gemini", "openai", "ollama", "expert_kb"])
        p.add_argument("--api-key", type=str, default="", help="API Key cho Gemini/OpenAI (tùy chọn)")
        p.add_argument("--model-name", type=str, default="", help="Tên model LLM (tùy chọn)")

    for sub_name in ("build-data", "train", "audit", "advise", "all", "gui"):
        sp = sub.add_parser(sub_name)
        add_common_args(sp)

    args = parser.parse_args()
    if not args.command:
        args.command = "all"
        args.samples_per_class = 600
        args.epochs = 28
        args.batch_size = 64
        args.seed = 42
        args.profile = "all"
        args.provider = "auto"
        args.api_key = ""
        args.model_name = ""

    if args.command == "build-data":
        cmd_build_data(args)
    elif args.command == "train":
        cmd_train(args)
    elif args.command == "audit":
        cmd_audit(args)
    elif args.command == "advise":
        cmd_advise(args)
    elif args.command == "gui":
        from gui_pyqt6 import launch_gui
        launch_gui()
    elif args.command == "all":
        cmd_build_data(args)
        cmd_train(args)
        cmd_audit(args)
        # Run Track C on Profile 3 (Lucky13 CBC Timing Oracle) or latest audited profile
        cmd_advise(args)


if __name__ == "__main__":
    main()
