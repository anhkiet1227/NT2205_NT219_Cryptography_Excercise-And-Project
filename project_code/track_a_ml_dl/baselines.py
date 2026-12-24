"""
Track A: baselines, controls and ablation on the measured dataset.

Compares the trained models with:
  - the evidence rules of Track B (no learning),
  - a majority-class guess,
  - a random-label control (labels shuffled in train: should fall to chance),
  - a ciphertext-only model (features an eavesdropper gets from ciphertexts alone),
  - feature-group ablation and seed variation for RandomForest.

Output: outputs/reports/track_a_baselines.json and track_a_baselines.md
Usage (from project_code/): python -m track_a_ml_dl.baselines
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support

from track_a_ml_dl.dataset_builder import CLASS_LABELS, FEATURE_NAMES
from track_a_ml_dl.trainer_evaluator import _bootstrap_ci, resolve_dataset_path

ROOT = Path(__file__).resolve().parents[1]

# Features computed only from ciphertext / IV / token structure (no decrypt queries, no timing).
CIPHERTEXT_ONLY = [
    "ciphertext_shannon_entropy", "ciphertext_chi_square", "ecb_block_collision_rate",
    "iv_entropy", "iv_uniqueness_ratio", "iv_sequential_autocorr", "iv_hamming_dist_mean",
    "iv_zero_byte_ratio", "keystream_xor_leak_score", "auth_tag_bit_length_norm", "aead_mode_flag",
]
GROUPS = {
    "timing": ["timing_mean_us", "timing_std_us", "timing_skewness", "timing_p95_p05_spread_us",
               "tvla_welch_t_stat", "padding_error_timing_delta_us"],
    "error_oracle": ["padding_oracle_error_leak_rate", "tag_forgery_acceptance_rate",
                     "ciphertext_malleability_score", "wycheproof_anomaly_score"],
    "iv_nonce": ["iv_entropy", "iv_uniqueness_ratio", "iv_sequential_autocorr", "iv_hamming_dist_mean",
                 "iv_zero_byte_ratio", "keystream_xor_leak_score"],
    "kdf": ["key_derivation_entropy_score"],
    "ciphertext_stats": ["ciphertext_shannon_entropy", "ciphertext_chi_square", "ecb_block_collision_rate"],
}


def _scores(y: np.ndarray, p: np.ndarray, seed: int = 0) -> Dict:
    f1 = precision_recall_fscore_support(y, p, average="macro", zero_division=0)[2]
    return {"accuracy": round(float(np.mean(y == p)), 4), "macro_f1": round(float(f1), 4),
            "pass_fail_accuracy": round(float(np.mean((y != 0) == (p != 0))), 4),
            "ci95": _bootstrap_ci(y, p, seed, n_boot=500)}


def _rf(seed: int) -> RandomForestClassifier:
    return RandomForestClassifier(n_estimators=220, max_depth=16, min_samples_leaf=2, random_state=seed, n_jobs=-1)


def main(seed: int = 42) -> Dict:
    z = np.load(resolve_dataset_path(ROOT / "data", "measured"))
    X, y, split, rule = z["X_tab"], z["y"], z["split"], z["rule_primary"]
    idx = {s: np.where(split == s)[0] for s in ("train", "val", "test", "ood")}
    tr, te, ood = idx["train"], idx["test"], idx["ood"]
    col = {n: i for i, n in enumerate(FEATURE_NAMES)}

    def fit_eval(cols: List[str], s: int = seed, y_train=None) -> Dict:
        c = [col[n] for n in cols]
        m = _rf(s).fit(X[tr][:, c], y[tr] if y_train is None else y_train)
        return {"test": _scores(y[te], m.predict(X[te][:, c]), s), "ood": _scores(y[ood], m.predict(X[ood][:, c]), s)}

    out: Dict = {"generated_at": datetime.now().isoformat(timespec="seconds"),
                 "dataset": str(resolve_dataset_path(ROOT / "data", "measured").relative_to(ROOT)),
                 "n": {k: int(len(v)) for k, v in idx.items()}}
    out["rules_track_b"] = {"test": _scores(y[te], rule[te]), "ood": _scores(y[ood], rule[ood])}
    maj = np.bincount(y[tr]).argmax()
    out["majority_class"] = {"test": _scores(y[te], np.full(len(te), maj)), "ood": _scores(y[ood], np.full(len(ood), maj))}
    rng = np.random.default_rng(seed)
    out["random_label_control"] = fit_eval(FEATURE_NAMES, y_train=rng.permutation(y[tr]))
    out["rf_all_22"] = fit_eval(FEATURE_NAMES)
    out["rf_ciphertext_only"] = fit_eval(CIPHERTEXT_ONLY) | {"features": CIPHERTEXT_ONLY}
    out["ablation_drop_group"] = {g: fit_eval([n for n in FEATURE_NAMES if n not in cols]) for g, cols in GROUPS.items()}
    seeds = [fit_eval(FEATURE_NAMES, s) for s in range(5)]
    out["rf_seed_variation"] = {
        split_name: {"accuracy_mean": round(float(np.mean([r[split_name]["accuracy"] for r in seeds])), 4),
                     "accuracy_std": round(float(np.std([r[split_name]["accuracy"] for r in seeds])), 4)}
        for split_name in ("test", "ood")}

    # Model (advisory) vs rule disagreements on test, using the saved RandomForest.
    summary = json.loads((ROOT / "outputs" / "saved_models" / "evaluation_summary.json").read_text())
    out["trained_models"] = {m: {"test_accuracy": r["accuracy"], "test_macro_f1": r["macro_f1"], "test_ci95": r.get("test_ci95"),
                                 "ood_accuracy": r.get("ood", {}).get("accuracy"), "ood_macro_f1": r.get("ood", {}).get("macro_f1"),
                                 "ood_ci95": r.get("ood", {}).get("ci95"),
                                 "test_per_class_f1": {k: v["f1"] for k, v in r["per_class"].items()},
                                 "ood_per_class_f1": r.get("ood", {}).get("per_class_f1")}
                             for m, r in summary["models"].items()}

    rep = ROOT / "outputs" / "reports"
    rep.mkdir(parents=True, exist_ok=True)
    (rep / "track_a_baselines.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    (rep / "track_a_baselines.md").write_text(_markdown(out), encoding="utf-8")
    print(_markdown(out))
    return out


def _pct(x) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


def _ci(c) -> str:
    return "-" if not c else f"[{100 * c['accuracy'][0]:.1f}, {100 * c['accuracy'][1]:.1f}]"


def _markdown(o: Dict) -> str:
    L = ["# Track A: so sánh với baseline (dataset đo thật)", "",
         f"Nguồn: `{o['dataset']}`. Sinh lúc {o['generated_at']}. Số mẫu: {o['n']}.", "",
         "| Phương pháp | Test acc | CI95 test | Test macro-F1 | OOD acc | CI95 OOD | OOD PASS/FAIL |", "|---|---|---|---|---|---|---|"]

    def row(name, r):
        L.append(f"| {name} | {_pct(r['test']['accuracy'])} | {_ci(r['test']['ci95'])} | {_pct(r['test']['macro_f1'])} | "
                 f"{_pct(r['ood']['accuracy'])} | {_ci(r['ood']['ci95'])} | {_pct(r['ood']['pass_fail_accuracy'])} |")
    row("Luật bằng chứng Track B (không học)", o["rules_track_b"])
    row("Đoán lớp đông nhất", o["majority_class"])
    row("Đối chứng nhãn xáo trộn (RF)", o["random_label_control"])
    row("RF, 22 đặc trưng", o["rf_all_22"])
    row("RF, chỉ đặc trưng từ ciphertext", o["rf_ciphertext_only"])
    for g, r in o["ablation_drop_group"].items():
        row(f"RF, bỏ nhóm `{g}`", r)
    L += ["", "## 6 model đã train (outputs/saved_models/evaluation_summary.json)", "",
          "| Model | Test acc | CI95 | Macro-F1 | OOD acc | CI95 OOD | OOD macro-F1 |", "|---|---|---|---|---|---|---|"]
    for m, r in o["trained_models"].items():
        L.append(f"| {m} | {_pct(r['test_accuracy'])} | {_ci(r['test_ci95'])} | {_pct(r['test_macro_f1'])} | "
                 f"{_pct(r['ood_accuracy'])} | {_ci(r['ood_ci95'])} | {_pct(r['ood_macro_f1'])} |")
    L += ["", "## F1 từng lớp (RandomForest)", "", "| Lớp | Test F1 | OOD F1 |", "|---|---|---|"]
    rf = o["trained_models"]["ML_RandomForest"]
    for c in CLASS_LABELS.values():
        L.append(f"| {c} | {_pct(rf['test_per_class_f1'][c])} | {_pct((rf['ood_per_class_f1'] or {}).get(c))} |")
    sv = o["rf_seed_variation"]
    L += ["", f"RF qua 5 seed: test {_pct(sv['test']['accuracy_mean'])} ± {_pct(sv['test']['accuracy_std'])}, "
          f"OOD {_pct(sv['ood']['accuracy_mean'])} ± {_pct(sv['ood']['accuracy_std'])}.", "",
          "Ghi chú:",
          "- Service là service lab có lỗi cài sẵn; ngưỡng luật cố định từ trước, không chỉnh theo kết quả.",
          "- Dòng `RF, 22 đặc trưng` train trên đặc trưng thô; RF trong bảng 6 model train trên đặc trưng đã chuẩn hóa.",
          "  Trên OOD hai con số lệch nhau vài điểm; độ lệch giữa các seed ở trên cho thấy OOD của RF dao động cỡ đó.",
          "- Đối chứng nhãn xáo trộn có PASS/FAIL OOD cao chỉ vì 10/11 lớp là FAIL, đoán FAIL gần như luôn đúng.", ""]
    return "\n".join(L)


if __name__ == "__main__":
    main()
