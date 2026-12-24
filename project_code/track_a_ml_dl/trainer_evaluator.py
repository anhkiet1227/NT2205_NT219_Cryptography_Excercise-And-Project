"""
Track A: Training, Evaluation, Chart Generation & Inference Engine
for Machine Learning (Random Forest, HistGradientBoosting, SVM-RBF)
and Deep Learning (CryptoMLP, Crypto1DCNN, CryptoBiLSTM) across
11 Classes (1 Secure PASS Baseline + 10 Most Common AES Vulnerabilities).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, Any, List

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.preprocessing import StandardScaler, label_binarize
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    confusion_matrix,
    roc_auc_score,
    roc_curve,
    auc,
)

from .dataset_builder import CLASS_LABELS, SHORT_CLASS_LABELS, FEATURE_NAMES
from .models_dl import CryptoMLP, Crypto1DCNN, CryptoBiLSTM


SHORT_CLASS_NAMES = [SHORT_CLASS_LABELS[i] for i in sorted(SHORT_CLASS_LABELS.keys())]


def train_and_evaluate_all(
    data_dir: Path,
    output_dir: Path,
    epochs: int = 25,
    batch_size: int = 64,
    seed: int = 42,
    log_fn=print,
    dataset: str = "measured",
) -> Dict[str, Any]:
    """
    Train all 3 Machine Learning models and 3 Deep Learning models on the
    11-class AES vulnerability dataset, evaluate on the held-out Test set,
    save weights, and generate 5 high-resolution diagnostic charts.
    """
    np.random.seed(seed)
    torch.manual_seed(seed)

    npz_path = resolve_dataset_path(data_dir, dataset)
    log_fn(f"[Track A] Dataset: {npz_path}")
    if not npz_path.exists():
        raise FileNotFoundError(f"Chưa tìm thấy dataset tại {npz_path}. Hãy chạy build-data trước.")

    data = np.load(npz_path, allow_pickle=True)
    X_tab: np.ndarray = data["X_tab"].astype(np.float32)
    X_seq: np.ndarray = data["X_seq"].astype(np.float32)
    y: np.ndarray = data["y"].astype(np.int64)

    idx_ood = None
    if "split" in data.files:
        # Measured dataset: the split was fixed per service when the data was generated.
        split = data["split"]
        idx_train, idx_val, idx_test = (np.where(split == s)[0] for s in ("train", "val", "test"))
        idx_ood = np.where(split == "ood")[0]
        y_train, y_val, y_test = y[idx_train], y[idx_val], y[idx_test]
    else:
        # Legacy synthetic dataset: split 70% Train, 15% Validation, 15% Test (stratified)
        idx_all = np.arange(len(y))
        idx_train, idx_temp, y_train, y_temp = train_test_split(
            idx_all, y, test_size=0.30, stratify=y, random_state=seed
        )
        idx_val, idx_test, y_val, y_test = train_test_split(
            idx_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=seed
        )
    X_tab_ood = None

    scaler = StandardScaler()
    X_tab_train = scaler.fit_transform(X_tab[idx_train])
    X_tab_val = scaler.transform(X_tab[idx_val])
    X_tab_test = scaler.transform(X_tab[idx_test])
    if idx_ood is not None and len(idx_ood):
        X_tab_ood = scaler.transform(X_tab[idx_ood])
        y_ood = y[idx_ood]

    X_seq_train = X_seq[idx_train]
    X_seq_val = X_seq[idx_val]
    X_seq_test = X_seq[idx_test]

    models_dir = output_dir / "saved_models"
    charts_dir = output_dir / "charts"
    models_dir.mkdir(parents=True, exist_ok=True)
    charts_dir.mkdir(parents=True, exist_ok=True)

    results: Dict[str, Any] = {}
    test_probs_dict: Dict[str, np.ndarray] = {}
    test_preds_dict: Dict[str, np.ndarray] = {}

    # =========================================================================
    # 1. Train Machine Learning Models
    # =========================================================================
    ml_definitions = {
        "ML_RandomForest": RandomForestClassifier(
            n_estimators=220, max_depth=16, min_samples_leaf=2, random_state=seed, n_jobs=-1
        ),
        "ML_HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=160, learning_rate=0.08, max_depth=12, random_state=seed
        ),
        "ML_SVM_RBF": CalibratedClassifierCV(
            SVC(C=3.0, kernel="rbf", gamma="scale", random_state=seed), cv=3
        ),
    }

    trained_ml_models = {}
    for name, clf in ml_definitions.items():
        log_fn(f"[Track A - ML] Đang huấn luyện {name} trên 11 lớp (1 Secure + 10 Lỗ hổng AES)...")
        t0 = time.perf_counter()
        clf.fit(X_tab_train, y_train)
        elapsed = time.perf_counter() - t0

        probs = clf.predict_proba(X_tab_test)
        preds = np.argmax(probs, axis=1)
        metrics = _compute_classification_metrics(y_test, preds, probs)
        metrics["train_time_sec"] = round(elapsed, 3)
        metrics["type"] = "Machine Learning"
        metrics["test_ci95"] = _bootstrap_ci(y_test, preds, seed)
        if X_tab_ood is not None:
            ood_pred = np.argmax(clf.predict_proba(X_tab_ood), axis=1)
            metrics["ood"] = _ood_metrics(y_ood, ood_pred, seed)

        results[name] = metrics
        test_probs_dict[name] = probs
        test_preds_dict[name] = preds
        trained_ml_models[name] = clf
        log_fn(
            f"  -> {name}: Test Accuracy={metrics['accuracy']*100:.2f}%, "
            f"Macro-F1={metrics['macro_f1']*100:.2f}%, ROC-AUC={metrics['roc_auc']:.4f} ({elapsed:.2f}s)"
        )

    saved_model_files: Dict[str, str] = {}
    scaler_path = models_dir / "feature_scaler.joblib"
    joblib.dump(scaler, scaler_path)
    saved_model_files["feature_scaler"] = str(scaler_path)

    for mname, clf in trained_ml_models.items():
        mpath = models_dir / f"{mname}.joblib"
        joblib.dump(clf, mpath)
        saved_model_files[mname] = str(mpath)
        log_fn(f"  [Saved ML] {mpath}")

    ml_bundle_path = models_dir / "ml_models.joblib"
    joblib.dump({"scaler": scaler, "models": trained_ml_models}, ml_bundle_path)
    saved_model_files["ml_models_bundle"] = str(ml_bundle_path)

    # =========================================================================
    # 2. Train Deep Learning Models (PyTorch)
    # =========================================================================
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    num_classes = len(CLASS_LABELS)
    in_features = X_tab.shape[1]
    seq_len = X_seq.shape[1]

    dl_definitions = {
        "DL_CryptoMLP": CryptoMLP(in_features=in_features, num_classes=num_classes),
        "DL_Crypto1DCNN": Crypto1DCNN(in_features=in_features, seq_len=seq_len, num_classes=num_classes),
        "DL_CryptoBiLSTM": CryptoBiLSTM(in_features=in_features, seq_len=seq_len, num_classes=num_classes),
    }

    train_ds = TensorDataset(
        torch.tensor(X_tab_train, dtype=torch.float32),
        torch.tensor(X_seq_train, dtype=torch.float32),
        torch.tensor(y_train, dtype=torch.long),
    )
    val_ds = TensorDataset(
        torch.tensor(X_tab_val, dtype=torch.float32),
        torch.tensor(X_seq_val, dtype=torch.float32),
        torch.tensor(y_val, dtype=torch.long),
    )
    test_ds = TensorDataset(
        torch.tensor(X_tab_test, dtype=torch.float32),
        torch.tensor(X_seq_test, dtype=torch.float32),
        torch.tensor(y_test, dtype=torch.long),
    )

    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False)
    test_loader = DataLoader(test_ds, batch_size=batch_size, shuffle=False)

    dl_histories: Dict[str, Dict[str, List[float]]] = {}
    dl_state_dicts: Dict[str, Any] = {}

    for name, model in dl_definitions.items():
        log_fn(f"[Track A - DL] Đang huấn luyện {name} ({epochs} epochs trên {device})...")
        model = model.to(device)
        criterion = nn.CrossEntropyLoss(label_smoothing=0.02)
        optimizer = torch.optim.AdamW(model.parameters(), lr=1.8e-3, weight_decay=1e-4)
        scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

        history = {"train_loss": [], "val_loss": [], "train_acc": [], "val_acc": []}
        best_val_acc = -1.0
        best_state = None
        t0 = time.perf_counter()

        for _ in range(epochs):
            model.train()
            tr_loss, tr_correct, tr_total = 0.0, 0, 0
            for bx_tab, bx_seq, by in train_loader:
                bx_tab, bx_seq, by = bx_tab.to(device), bx_seq.to(device), by.to(device)
                optimizer.zero_grad()
                logits = model(bx_tab, bx_seq)
                loss = criterion(logits, by)
                loss.backward()
                optimizer.step()

                tr_loss += loss.item() * by.size(0)
                tr_correct += (logits.argmax(dim=1) == by).sum().item()
                tr_total += by.size(0)

            scheduler.step()

            model.eval()
            vl_loss, vl_correct, vl_total = 0.0, 0, 0
            with torch.no_grad():
                for bx_tab, bx_seq, by in val_loader:
                    bx_tab, bx_seq, by = bx_tab.to(device), bx_seq.to(device), by.to(device)
                    logits = model(bx_tab, bx_seq)
                    loss = criterion(logits, by)
                    vl_loss += loss.item() * by.size(0)
                    vl_correct += (logits.argmax(dim=1) == by).sum().item()
                    vl_total += by.size(0)

            ep_tr_loss = tr_loss / tr_total
            ep_vl_loss = vl_loss / vl_total
            ep_tr_acc = tr_correct / tr_total
            ep_vl_acc = vl_correct / vl_total

            history["train_loss"].append(round(ep_tr_loss, 4))
            history["val_loss"].append(round(ep_vl_loss, 4))
            history["train_acc"].append(round(ep_tr_acc, 4))
            history["val_acc"].append(round(ep_vl_acc, 4))

            if ep_vl_acc >= best_val_acc:
                best_val_acc = ep_vl_acc
                best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

        elapsed = time.perf_counter() - t0
        if best_state is not None:
            model.load_state_dict(best_state)
        dl_state_dicts[name] = {k: v.cpu() for k, v in model.state_dict().items()}
        dl_histories[name] = history

        model.eval()
        all_probs = []
        with torch.no_grad():
            for bx_tab, bx_seq, _ in test_loader:
                bx_tab, bx_seq = bx_tab.to(device), bx_seq.to(device)
                logits = model(bx_tab, bx_seq)
                probs = torch.softmax(logits, dim=1).cpu().numpy()
                all_probs.append(probs)

        probs_np = np.vstack(all_probs)
        preds_np = np.argmax(probs_np, axis=1)
        metrics = _compute_classification_metrics(y_test, preds_np, probs_np)
        metrics["train_time_sec"] = round(elapsed, 3)
        metrics["type"] = "Deep Learning"
        metrics["test_ci95"] = _bootstrap_ci(y_test, preds_np, seed)
        if X_tab_ood is not None:
            with torch.no_grad():
                lo = model(torch.tensor(X_tab_ood, dtype=torch.float32).to(device),
                           torch.tensor(X_seq[idx_ood], dtype=torch.float32).to(device))
            metrics["ood"] = _ood_metrics(y_ood, lo.argmax(dim=1).cpu().numpy(), seed)

        results[name] = metrics
        test_probs_dict[name] = probs_np
        test_preds_dict[name] = preds_np
        log_fn(
            f"  -> {name}: Test Accuracy={metrics['accuracy']*100:.2f}%, "
            f"Macro-F1={metrics['macro_f1']*100:.2f}%, ROC-AUC={metrics['roc_auc']:.4f} ({elapsed:.2f}s)"
        )

    for dname, sdict in dl_state_dicts.items():
        dpath = models_dir / f"{dname}.pt"
        torch.save(
            {
                "model_name": dname,
                "in_features": in_features,
                "seq_len": seq_len,
                "num_classes": num_classes,
                "state_dict": sdict,
            },
            dpath,
        )
        saved_model_files[dname] = str(dpath)
        log_fn(f"  [Saved DL] {dpath}")

    dl_bundle_path = models_dir / "dl_models.pt"
    torch.save(
        {
            "in_features": in_features,
            "seq_len": seq_len,
            "num_classes": num_classes,
            "state_dicts": dl_state_dicts,
        },
        dl_bundle_path,
    )
    saved_model_files["dl_models_bundle"] = str(dl_bundle_path)

    # =========================================================================
    # 3. Generate Diagnostic & Evaluation Charts
    # =========================================================================
    log_fn("[Track A] Đang xuất 5 biểu đồ đánh giá chất lượng cao...")
    chart_paths = _generate_all_charts(
        charts_dir=charts_dir,
        results=results,
        y_test=y_test,
        test_preds_dict=test_preds_dict,
        test_probs_dict=test_probs_dict,
        dl_histories=dl_histories,
        rf_model=trained_ml_models["ML_RandomForest"],
        X_tab_raw=X_tab,
        y_raw=y,
    )

    best_ml = max([k for k in results if k.startswith("ML_")], key=lambda k: results[k]["macro_f1"])
    best_dl = max([k for k in results if k.startswith("DL_")], key=lambda k: results[k]["macro_f1"])

    rf_importances = trained_ml_models["ML_RandomForest"].feature_importances_
    ranked_features = sorted(
        zip(FEATURE_NAMES, [round(float(x), 4) for x in rf_importances]),
        key=lambda item: item[1],
        reverse=True,
    )

    summary = {
        "dataset_splits": {
            "total_samples": int(len(y)),
            "train_samples": int(len(y_train)),
            "val_samples": int(len(y_val)),
            "test_samples": int(len(y_test)),
            "ood_samples": int(len(idx_ood)) if idx_ood is not None else 0,
            "dataset_file": str(npz_path),
            "split_method": "per-service split fixed at generation" if idx_ood is not None else "stratified row split",
            "num_classes": int(num_classes),
            "num_vulnerabilities": 10,
        },
        "best_ml_model": best_ml,
        "best_dl_model": best_dl,
        "models": results,
        "dl_histories": dl_histories,
        "feature_importance_ranking": ranked_features,
        "saved_model_files": saved_model_files,
        "chart_paths": chart_paths,
    }
    summary_path = models_dir / "evaluation_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    log_fn(f"[Track A] Đã lưu báo cáo đánh giá tại: {summary_path}")
    return summary


def resolve_dataset_path(data_dir: Path, dataset: str = "measured") -> Path:
    """measured -> data/processed/measured/ (black-box measurements); synthetic -> legacy file."""
    if dataset == "measured":
        return data_dir / "processed" / "measured" / "aes_dataset_tensors.npz"
    return data_dir / "processed" / "aes_dataset_tensors.npz"


def _bootstrap_ci(y_true: np.ndarray, y_pred: np.ndarray, seed: int, n_boot: int = 1000) -> Dict[str, List[float]]:
    """95% percentile bootstrap interval for accuracy and macro-F1 (resampling test samples)."""
    rng = np.random.default_rng(seed)
    n = len(y_true)
    accs, f1s = [], []
    for _ in range(n_boot):
        i = rng.integers(0, n, n)
        accs.append(float(np.mean(y_true[i] == y_pred[i])))
        f1s.append(float(precision_recall_fscore_support(y_true[i], y_pred[i], average="macro", zero_division=0)[2]))
    q = lambda v: [round(float(np.percentile(v, 2.5)), 4), round(float(np.percentile(v, 97.5)), 4)]
    return {"accuracy": q(accs), "macro_f1": q(f1s)}


def _ood_metrics(y_true: np.ndarray, y_pred: np.ndarray, seed: int) -> Dict[str, Any]:
    _, _, f1, _ = precision_recall_fscore_support(y_true, y_pred, labels=list(CLASS_LABELS.keys()), average=None, zero_division=0)
    return {
        "n": int(len(y_true)),
        "accuracy": round(float(np.mean(y_true == y_pred)), 4),
        "macro_f1": round(float(precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)[2]), 4),
        "pass_fail_accuracy": round(float(np.mean((y_true != 0) == (y_pred != 0))), 4),
        "ci95": _bootstrap_ci(y_true, y_pred, seed),
        "per_class_f1": {CLASS_LABELS[c]: round(float(f1[c]), 4) for c in CLASS_LABELS},
    }


def _compute_classification_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray
) -> Dict[str, Any]:
    acc = float(accuracy_score(y_true, y_pred))
    prec, rec, f1, _ = precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)
    per_prec, per_rec, per_f1, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=list(CLASS_LABELS.keys()), average=None, zero_division=0
    )
    y_bin = label_binarize(y_true, classes=list(CLASS_LABELS.keys()))
    roc_auc = float(roc_auc_score(y_bin, y_prob, average="macro", multi_class="ovr"))
    cm = confusion_matrix(y_true, y_pred, labels=list(CLASS_LABELS.keys())).tolist()

    per_class = {}
    for cid, cname in CLASS_LABELS.items():
        per_class[cname] = {
            "precision": round(float(per_prec[cid]), 4),
            "recall": round(float(per_rec[cid]), 4),
            "f1": round(float(per_f1[cid]), 4),
        }

    return {
        "accuracy": round(acc, 4),
        "macro_precision": round(float(prec), 4),
        "macro_recall": round(float(rec), 4),
        "macro_f1": round(float(f1), 4),
        "roc_auc": round(roc_auc, 4),
        "confusion_matrix": cm,
        "per_class": per_class,
    }


def _generate_all_charts(
    charts_dir: Path,
    results: Dict[str, Any],
    y_test: np.ndarray,
    test_preds_dict: Dict[str, np.ndarray],
    test_probs_dict: Dict[str, np.ndarray],
    dl_histories: Dict[str, Dict[str, List[float]]],
    rf_model: RandomForestClassifier,
    X_tab_raw: np.ndarray,
    y_raw: np.ndarray,
) -> Dict[str, str]:
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
    chart_paths: Dict[str, str] = {}

    # -------------------------------------------------------------------------
    # Chart 1: Model Performance Comparison (ML vs DL)
    # -------------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(11.5, 5.5), dpi=140)
    model_names = list(results.keys())
    accs = [results[m]["accuracy"] * 100 for m in model_names]
    f1s = [results[m]["macro_f1"] * 100 for m in model_names]
    aucs = [results[m]["roc_auc"] * 100 for m in model_names]

    x = np.arange(len(model_names))
    w = 0.25
    b1 = ax.bar(x - w, accs, width=w, label="Test Accuracy (%)", color="#2563eb")
    b2 = ax.bar(x, f1s, width=w, label="Macro F1-Score (%)", color="#10b981")
    b3 = ax.bar(x + w, aucs, width=w, label="ROC-AUC (%)", color="#f59e0b")

    ax.set_ylim(75, 103)
    ax.set_xticks(x)
    ax.set_xticklabels(model_names, rotation=12, fontweight="bold")
    ax.set_ylabel("Score (%)")
    ax.set_title(
        "Track A: So Sánh Hiệu Năng 6 Mô Hình ML & DL Trên 10 Lỗ Hổng AES Phổ Biến Nhất (+1 Secure Baseline)",
        fontsize=12.5,
        fontweight="bold",
    )
    ax.legend(loc="lower right", frameon=True)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
            )

    fig.tight_layout()
    p1 = charts_dir / "1_model_comparison_bar.png"
    fig.savefig(p1)
    plt.close(fig)
    chart_paths["model_comparison"] = str(p1)

    # -------------------------------------------------------------------------
    # Chart 2: Side-by-Side Confusion Matrices (Best ML vs Best DL on 11 classes)
    # -------------------------------------------------------------------------
    best_ml = max([k for k in results if k.startswith("ML_")], key=lambda k: results[k]["macro_f1"])
    best_dl = max([k for k in results if k.startswith("DL_")], key=lambda k: results[k]["macro_f1"])

    fig, axes = plt.subplots(1, 2, figsize=(15.5, 6.8), dpi=140)
    for ax, mname, cmap in zip(axes, [best_ml, best_dl], ["Blues", "Greens"]):
        cm = confusion_matrix(y_test, test_preds_dict[mname], labels=list(CLASS_LABELS.keys()))
        sns.heatmap(
            cm,
            annot=True,
            fmt="d",
            cmap=cmap,
            xticklabels=SHORT_CLASS_NAMES,
            yticklabels=SHORT_CLASS_NAMES,
            ax=ax,
            cbar=False,
            annot_kws={"size": 8},
        )
        ax.set_title(
            f"Confusion Matrix (11 Lớp): {mname}\n(Macro-F1: {results[mname]['macro_f1']*100:.2f}%)",
            fontweight="bold",
        )
        ax.set_xlabel("Predicted AES Class")
        ax.set_ylabel("True AES Class")
        ax.tick_params(axis="x", rotation=40, labelsize=8)
        ax.tick_params(axis="y", rotation=0, labelsize=8)

    fig.tight_layout()
    p2 = charts_dir / "2_confusion_matrices.png"
    fig.savefig(p2)
    plt.close(fig)
    chart_paths["confusion_matrices"] = str(p2)

    # -------------------------------------------------------------------------
    # Chart 3: Multi-Class ROC-AUC Curves (Best DL Model across 11 Classes)
    # -------------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(10, 6.5), dpi=140)
    y_bin = label_binarize(y_test, classes=list(CLASS_LABELS.keys()))
    probs_dl = test_probs_dict[best_dl]
    cmap_11 = matplotlib.colormaps["tab20"].resampled(len(CLASS_LABELS))

    for i, cname in SHORT_CLASS_LABELS.items():
        fpr, tpr, _ = roc_curve(y_bin[:, i], probs_dl[:, i])
        roc_auc_val = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=cmap_11(i), lw=2.0, label=f"{cname} (AUC = {roc_auc_val:.4f})")

    ax.plot([0, 1], [0, 1], "k--", lw=1.2, label="Random Guess (AUC = 0.5000)")
    ax.set_xlim([-0.02, 1.0])
    ax.set_ylim([0.0, 1.03])
    ax.set_xlabel("False Positive Rate (FPR)")
    ax.set_ylabel("True Positive Rate (TPR)")
    ax.set_title(f"Multi-Class ROC Curves (11 Lớp AES) — {best_dl}", fontsize=13, fontweight="bold")
    ax.legend(loc="lower right", frameon=True, fontsize=8)
    fig.tight_layout()
    p3 = charts_dir / "3_roc_curves_multiclass.png"
    fig.savefig(p3)
    plt.close(fig)
    chart_paths["roc_curves"] = str(p3)

    # -------------------------------------------------------------------------
    # Chart 4: Deep Learning Training & Validation Curves
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(12.5, 5), dpi=140)
    dl_colors = {"DL_CryptoMLP": "#2563eb", "DL_Crypto1DCNN": "#10b981", "DL_CryptoBiLSTM": "#8b5cf6"}

    for mname, hist in dl_histories.items():
        ep = np.arange(1, len(hist["train_loss"]) + 1)
        c = dl_colors.get(mname, "#333333")
        axes[0].plot(ep, hist["train_loss"], linestyle="-", color=c, lw=2, label=f"{mname} (Train)")
        axes[0].plot(ep, hist["val_loss"], linestyle="--", color=c, lw=1.8, label=f"{mname} (Val)")
        axes[1].plot(ep, [a * 100 for a in hist["train_acc"]], linestyle="-", color=c, lw=2, label=f"{mname} (Train)")
        axes[1].plot(ep, [a * 100 for a in hist["val_acc"]], linestyle="--", color=c, lw=1.8, label=f"{mname} (Val)")

    axes[0].set_title("Deep Learning Cross-Entropy Loss", fontweight="bold")
    axes[0].set_xlabel("Epoch")
    axes[0].set_ylabel("Loss")
    axes[0].legend(fontsize=8)

    axes[1].set_title("Deep Learning Accuracy (%)", fontweight="bold")
    axes[1].set_xlabel("Epoch")
    axes[1].set_ylabel("Accuracy (%)")
    axes[1].legend(fontsize=8)

    fig.tight_layout()
    p4 = charts_dir / "4_dl_training_curves.png"
    fig.savefig(p4)
    plt.close(fig)
    chart_paths["dl_training_curves"] = str(p4)

    # -------------------------------------------------------------------------
    # Chart 5: Feature Importance & Side-Channel TVLA Timing Analysis
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(14.0, 5.8), dpi=140)

    importances = rf_model.feature_importances_
    sorted_idx = np.argsort(importances)[-14:]
    axes[0].barh(
        [FEATURE_NAMES[i] for i in sorted_idx],
        importances[sorted_idx],
        color="#0ea5e9",
        edgecolor="#0369a1",
    )
    axes[0].set_title("Top 14 Đặc Trưng Mật Mã Quan Trọng Nhất (Random Forest)", fontweight="bold")
    axes[0].set_xlabel("Feature Importance Score")

    tvla_col_idx = FEATURE_NAMES.index("tvla_welch_t_stat")
    vals_sec = X_tab_raw[y_raw == 0, tvla_col_idx]
    vals_timing = X_tab_raw[y_raw == 5, tvla_col_idx]
    vals_other = X_tab_raw[(y_raw != 0) & (y_raw != 5), tvla_col_idx]

    sns.kdeplot(vals_sec, ax=axes[1], fill=True, alpha=0.3, lw=2, color="#10b981", label="Class 0: Secure AES-GCM (PASS)")
    sns.kdeplot(vals_other, ax=axes[1], fill=True, alpha=0.25, lw=2, color="#3b82f6", label="Classes 1..4, 6..10: Non-Timing Vulns")
    sns.kdeplot(vals_timing, ax=axes[1], fill=True, alpha=0.35, lw=2.2, color="#ef4444", label="Class 5: CBC Timing Oracle (Lucky13)")

    axes[1].axvline(4.5, color="#dc2626", linestyle="--", lw=2.2, label="Ngưỡng Rò Rỉ TVLA (|t| = 4.5)")
    axes[1].set_title("Kiểm Định Kênh Kề Thời Gian TVLA (Welch's |t|-test)", fontweight="bold")
    axes[1].set_xlabel("Welch's |t|-statistic")
    axes[1].set_ylabel("Mật độ (Density)")
    axes[1].set_xlim(0, 25)
    axes[1].legend(fontsize=8.5)

    fig.tight_layout()
    p5 = charts_dir / "5_feature_importance_and_tvla.png"
    fig.savefig(p5)
    plt.close(fig)
    chart_paths["feature_importance_tvla"] = str(p5)

    return chart_paths


# =============================================================================
# Unified Track A Inference Engine (Used by Track B Pentest & Streamlit UI)
# =============================================================================

class TrackAInferenceEngine:
    """Loads all 6 trained ML & DL models from Track A and performs ensemble + per-model inference."""

    def __init__(self, models_dir: Path):
        self.models_dir = models_dir
        ml_bundle = joblib.load(models_dir / "ml_models.joblib")
        self.scaler: StandardScaler = ml_bundle["scaler"]
        self.ml_models: Dict[str, Any] = ml_bundle["models"]

        dl_bundle = torch.load(models_dir / "dl_models.pt", map_location="cpu", weights_only=True)
        in_features = dl_bundle["in_features"]
        seq_len = dl_bundle["seq_len"]
        num_classes = dl_bundle["num_classes"]

        self.dl_models: Dict[str, nn.Module] = {
            "DL_CryptoMLP": CryptoMLP(in_features, num_classes),
            "DL_Crypto1DCNN": Crypto1DCNN(in_features, seq_len, num_classes),
            "DL_CryptoBiLSTM": CryptoBiLSTM(in_features, seq_len, num_classes),
        }
        for name, net in self.dl_models.items():
            net.load_state_dict(dl_bundle["state_dicts"][name])
            net.eval()

    def predict_telemetry(self, features_vec: np.ndarray, trace_64: np.ndarray) -> Dict[str, Any]:
        """
        Run a session's 22-feature vector and 64-point trace through all 6 ML & DL models.
        Returns detailed per-model predictions, PASS/FAIL pentest status, and consensus class.
        """
        x_tab_raw = features_vec.reshape(1, -1).astype(np.float32)
        x_tab_scaled = self.scaler.transform(x_tab_raw).astype(np.float32)
        x_seq = trace_64.reshape(1, -1).astype(np.float32)

        model_votes: Dict[str, Dict[str, Any]] = {}
        prob_accum = np.zeros(len(CLASS_LABELS), dtype=np.float64)

        for name, clf in self.ml_models.items():
            probs = clf.predict_proba(x_tab_scaled)[0]
            pred_id = int(np.argmax(probs))
            prob_accum += probs
            model_votes[name] = {
                "predicted_class_id": pred_id,
                "predicted_class_name": CLASS_LABELS[pred_id],
                "verdict": "PASS" if pred_id == 0 else "FAIL",
                "confidence": round(float(probs[pred_id]), 4),
                "probabilities": {CLASS_LABELS[i]: round(float(probs[i]), 4) for i in range(len(probs))},
            }

        t_tab = torch.tensor(x_tab_scaled, dtype=torch.float32)
        t_seq = torch.tensor(x_seq, dtype=torch.float32)
        with torch.no_grad():
            for name, net in self.dl_models.items():
                logits = net(t_tab, t_seq)
                probs = torch.softmax(logits, dim=1).numpy()[0]
                pred_id = int(np.argmax(probs))
                prob_accum += probs
                model_votes[name] = {
                    "predicted_class_id": pred_id,
                    "predicted_class_name": CLASS_LABELS[pred_id],
                    "verdict": "PASS" if pred_id == 0 else "FAIL",
                    "confidence": round(float(probs[pred_id]), 4),
                    "probabilities": {CLASS_LABELS[i]: round(float(probs[i]), 4) for i in range(len(probs))},
                }

        avg_probs = prob_accum / len(model_votes)
        consensus_id = int(np.argmax(avg_probs))
        consensus_conf = float(avg_probs[consensus_id])
        is_vuln = bool(consensus_id != 0)

        return {
            "consensus_class_id": consensus_id,
            "consensus_class_name": CLASS_LABELS[consensus_id],
            "consensus_confidence": round(consensus_conf, 4),
            "is_vulnerable": is_vuln,
            "pentest_status": "FAIL" if is_vuln else "PASS",
            "pass_models_count": sum(1 for v in model_votes.values() if v["predicted_class_id"] == 0),
            "fail_models_count": sum(1 for v in model_votes.values() if v["predicted_class_id"] != 0),
            "ensemble_probabilities": {
                CLASS_LABELS[i]: round(float(avg_probs[i]), 4) for i in range(len(avg_probs))
            },
            "model_predictions": model_votes,
        }
