"""Track A (đề Topic 02, mục 12.1): dự đoán bit khóa S-AES bằng neural network.

Thí nghiệm known-plaintext trên cipher đồ chơi 16 bit:
  input  = 16 bit plaintext || 16 bit ciphertext
  nhãn   = 16 bit khóa (dự đoán từng bit)
So với: đoán ngẫu nhiên (0.5), mô hình tuyến tính (logistic), đối chứng nhãn xáo trộn,
và tấn công cổ điển vét cạn 2^16 khóa.

Không phải bằng chứng AES-128 bị phá: S-AES chỉ có 16 bit khóa, 2 vòng.

Chạy (trong project_code/):
  python -m track_a_cryptanalysis.saes_experiment            # bản đầy đủ
  python -m track_a_cryptanalysis.saes_experiment --quick    # bản nhỏ để thử
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import torch
from torch import nn

from . import saes

GENERATOR_VERSION = "saes-gen-v1"
PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "data" / "processed" / "saes"
REPORT_DIR = PROJECT_DIR / "outputs" / "reports"


# ---------------------------------------------------------------- dataset

def split_keys(seed: int, fractions=(0.70, 0.15, 0.15)) -> dict[str, np.ndarray]:
    """Chia toàn bộ 2^16 khóa thành 3 tập rời nhau: khóa ở test không bao giờ có trong train."""
    perm = np.random.default_rng(seed).permutation(1 << 16).astype(np.uint32)
    a = int(fractions[0] * len(perm))
    b = a + int(fractions[1] * len(perm))
    return {"train": perm[:a], "val": perm[a:b], "test": perm[b:]}


def generate_dataset(rounds: int, split_mode: str, sizes: dict[str, int], seed: int) -> dict:
    """Mỗi mẫu: plaintext ngẫu nhiên độc lập, khóa ngẫu nhiên (trong tập khóa của split)."""
    rng = np.random.default_rng(seed + 1000 * rounds)
    key_sets = split_keys(seed) if split_mode == "key" else None
    out = {}
    for split, n in sizes.items():
        pool = key_sets[split] if key_sets is not None else None
        key = rng.choice(pool, size=n) if pool is not None else rng.integers(0, 1 << 16, n, dtype=np.uint32)
        pt = rng.integers(0, 1 << 16, n, dtype=np.uint32)
        ct = saes.encrypt_np(pt, key.astype(np.uint32), rounds)
        out[split] = {"pt": pt.astype(np.uint16), "ct": ct.astype(np.uint16), "key": key.astype(np.uint16)}
    if split_mode == "key":
        tr, te = set(out["train"]["key"].tolist()), set(out["test"]["key"].tolist())
        va = set(out["val"]["key"].tolist())
        assert not (tr & te) and not (tr & va) and not (va & te), "key leak across splits"
    return out


def to_bits(x: np.ndarray, width: int = 16) -> np.ndarray:
    shifts = np.arange(width - 1, -1, -1, dtype=np.uint32)
    return ((x.astype(np.uint32)[:, None] >> shifts) & 1).astype(np.float32)


def features(d: dict) -> np.ndarray:
    return np.concatenate([to_bits(d["pt"]), to_bits(d["ct"])], axis=1)


def labels(d: dict) -> np.ndarray:
    return to_bits(d["key"])


# ---------------------------------------------------------------- models

def make_model(kind: str) -> nn.Module:
    if kind == "linear":
        return nn.Linear(32, 16)
    if kind == "mlp":
        return nn.Sequential(nn.Linear(32, 512), nn.ReLU(), nn.Linear(512, 512), nn.ReLU(),
                             nn.Linear(512, 256), nn.ReLU(), nn.Linear(256, 16))
    raise ValueError(kind)


def train(kind: str, Xtr, ytr, Xva, yva, seed: int, epochs: int, batch: int = 512) -> nn.Module:
    torch.manual_seed(seed)
    model = make_model(kind)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    loss_fn = nn.BCEWithLogitsLoss()
    Xtr_t, ytr_t = torch.from_numpy(Xtr), torch.from_numpy(ytr)
    Xva_t, yva_t = torch.from_numpy(Xva), torch.from_numpy(yva)
    gen = torch.Generator().manual_seed(seed)
    best, best_state, patience = float("inf"), None, 0
    for _ in range(epochs):
        model.train()
        for idx in torch.randperm(len(Xtr_t), generator=gen).split(batch):
            opt.zero_grad()
            loss_fn(model(Xtr_t[idx]), ytr_t[idx]).backward()
            opt.step()
        model.eval()
        with torch.no_grad():
            v = loss_fn(model(Xva_t), yva_t).item()
        if v < best - 1e-5:
            best, best_state, patience = v, {k: t.clone() for k, t in model.state_dict().items()}, 0
        else:
            patience += 1
            if patience >= 5:
                break
    model.load_state_dict(best_state)
    return model


def predict(model: nn.Module, X: np.ndarray) -> np.ndarray:
    model.eval()
    with torch.no_grad():
        return (model(torch.from_numpy(X)) > 0).numpy().astype(np.float32)


def bit_metrics(pred: np.ndarray, y: np.ndarray, rng: np.random.Generator, n_boot: int = 1000) -> dict:
    correct = (pred == y)
    per_sample = correct.mean(axis=1)
    boots = [per_sample[rng.integers(0, len(per_sample), len(per_sample))].mean() for _ in range(n_boot)]
    return {
        "bit_accuracy": float(per_sample.mean()),
        "ci95": [float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))],
        "per_bit_accuracy": [float(a) for a in correct.mean(axis=0)],
        "full_key_success": float(correct.all(axis=1).mean()),
        "n_test": int(len(y)),
    }


# ---------------------------------------------------------------- classical baseline

def brute_force(rounds: int, n_pairs: int, trials: int, seed: int) -> dict:
    """Known-plaintext vét cạn: thử cả 2^16 khóa, giữ các khóa khớp mọi cặp (P, C)."""
    rng = np.random.default_rng(seed)
    all_keys = np.arange(1 << 16, dtype=np.uint32)
    cands, found = [], 0
    t0 = time.perf_counter()
    for _ in range(trials):
        key = int(rng.integers(0, 1 << 16))
        pts = rng.choice(1 << 16, size=n_pairs, replace=False)
        alive = np.ones(1 << 16, dtype=bool)
        for p in pts:
            c = saes.encrypt(int(p), key, rounds)
            alive &= saes.encrypt_np(np.full(1 << 16, p, dtype=np.uint32), all_keys, rounds) == c
        cands.append(int(alive.sum()))
        found += int(alive[key])
    secs = (time.perf_counter() - t0) / trials
    return {"rounds": rounds, "pairs": n_pairs, "trials": trials,
            "true_key_in_candidates": found / trials,
            "mean_candidates": float(np.mean(cands)), "max_candidates": int(np.max(cands)),
            "unique_key_rate": float(np.mean(np.array(cands) == 1)),
            "encryptions_per_attack": n_pairs * (1 << 16), "seconds_per_attack": secs}


# ---------------------------------------------------------------- runner

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=PROJECT_DIR, text=True).strip()
    except Exception:
        return "unknown"


def run(quick: bool, seeds: list[int], out_tag: str = "") -> dict:
    torch.set_num_threads(4)
    sizes = ({"train": 20_000, "val": 4_000, "test": 4_000} if quick
             else {"train": 100_000, "val": 20_000, "test": 20_000})
    epochs = 10 if quick else 40
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    results = {"generated_at": datetime.now().isoformat(timespec="seconds"),
               "generator_version": GENERATOR_VERSION, "commit": _commit(),
               "cipher": "S-AES (Musa et al. 2003), 16-bit block, 16-bit key",
               "attack_model": "known plaintext: input P||C bits, label = 16 key bits",
               "sizes": sizes, "seeds": seeds, "epochs_max": epochs,
               "experiments": [], "learning_curve": [], "brute_force": [], "datasets": []}

    for rounds in (1, 2):
        for split_mode in ("key", "iid"):
            for seed in seeds:
                ds = generate_dataset(rounds, split_mode, sizes, seed)
                path = DATA_DIR / f"saes_r{rounds}_{split_mode}_seed{seed}{out_tag}.npz"
                np.savez_compressed(path, **{f"{s}_{k}": v for s, d in ds.items() for k, v in d.items()})
                results["datasets"].append({"file": str(path.relative_to(PROJECT_DIR)), "sha256": _sha256(path),
                                            "rounds": rounds, "split": split_mode, "seed": seed})
                Xtr, ytr = features(ds["train"]), labels(ds["train"])
                Xva, yva = features(ds["val"]), labels(ds["val"])
                Xte, yte = features(ds["test"]), labels(ds["test"])
                rng = np.random.default_rng(seed)
                rows = {}
                for kind in ("linear", "mlp"):
                    m = train(kind, Xtr, ytr, Xva, yva, seed, epochs)
                    rows[kind] = bit_metrics(predict(m, Xte), yte, rng)
                # đối chứng: nhãn xáo trộn (cùng phân phối đặc trưng, mất liên hệ P,C -> K)
                perm = np.random.default_rng(seed + 7).permutation(len(ytr))
                m = train("mlp", Xtr, ytr[perm], Xva, yva, seed, epochs)
                rows["mlp_random_labels"] = bit_metrics(predict(m, Xte), yte, rng)
                # đoán theo bit đa số của tập train
                maj = (ytr.mean(axis=0) >= 0.5).astype(np.float32)
                rows["majority_bit"] = bit_metrics(np.tile(maj, (len(yte), 1)), yte, rng)
                for method, r in rows.items():
                    results["experiments"].append({"rounds": rounds, "split": split_mode, "seed": seed,
                                                   "method": method, **r})
                print(f"r={rounds} split={split_mode} seed={seed}: " + ", ".join(
                    f"{k}={v['bit_accuracy']:.4f}" for k, v in rows.items()), flush=True)

    # đường học: kích thước train khác nhau, split theo khóa, seed đầu
    lc_sizes = [5_000, 20_000] if quick else [10_000, 30_000, 100_000, 300_000]
    for rounds in (1, 2):
        for n in lc_sizes:
            seed = seeds[0]
            ds = generate_dataset(rounds, "key", {"train": n, "val": sizes["val"], "test": sizes["test"]}, seed)
            m = train("mlp", features(ds["train"]), labels(ds["train"]),
                      features(ds["val"]), labels(ds["val"]), seed, epochs)
            r = bit_metrics(predict(m, features(ds["test"])), labels(ds["test"]), np.random.default_rng(seed))
            results["learning_curve"].append({"rounds": rounds, "train_size": n, **r})
            print(f"learning curve r={rounds} n={n}: {r['bit_accuracy']:.4f}", flush=True)

    trials = 20 if quick else 200
    for rounds in (1, 2):
        for pairs in (1, 2):
            results["brute_force"].append(brute_force(rounds, pairs, trials, seed=seeds[0]))

    results["seconds"] = round(time.perf_counter() - started, 1)
    return results


def summarize(results: dict) -> dict:
    """Trung bình qua seed cho từng (rounds, split, method)."""
    groups: dict = {}
    for e in results["experiments"]:
        groups.setdefault((e["rounds"], e["split"], e["method"]), []).append(e)
    rows = []
    for (rounds, split, method), es in sorted(groups.items()):
        accs = [e["bit_accuracy"] for e in es]
        best_bit = max(range(16), key=lambda b: np.mean([e["per_bit_accuracy"][b] for e in es]))
        rows.append({"rounds": rounds, "split": split, "method": method,
                     "bit_accuracy_mean": float(np.mean(accs)), "bit_accuracy_std": float(np.std(accs)),
                     "ci95_seed0": es[0]["ci95"],
                     "best_bit": best_bit,
                     "best_bit_accuracy": float(np.mean([e["per_bit_accuracy"][best_bit] for e in es])),
                     "full_key_success_mean": float(np.mean([e["full_key_success"] for e in es]))})
    return {"rows": rows}


METHOD_LABEL = {"linear": "Logistic (tuyến tính)", "mlp": "MLP 3 lớp ẩn",
                "mlp_random_labels": "MLP, nhãn xáo trộn (đối chứng)", "majority_bit": "Đoán bit đa số"}


def write_markdown(results: dict, summary: dict, path: Path, cmd: str) -> None:
    L = ["# Track A: dự đoán bit khóa S-AES bằng neural network", "",
         f"Sinh bởi `{cmd}` lúc {results['generated_at']} ({results['seconds']} s), commit `{results['commit'][:7]}`.",
         f"Cipher: {results['cipher']}. Mô hình tấn công: {results['attack_model']}.",
         f"Kích thước: {results['sizes']}, seed {results['seeds']}. Ngẫu nhiên = 50%.", "",
         "## Độ chính xác bit khóa trên tập test", "",
         "| Vòng | Split | Phương pháp | Bit acc (TB seed) | ± std | CI95 (seed đầu) | Bit tốt nhất | Đúng cả 16 bit |",
         "|---|---|---|---|---|---|---|---|"]
    for r in summary["rows"]:
        L.append(f"| {r['rounds']} | {r['split']} | {METHOD_LABEL[r['method']]} | {100*r['bit_accuracy_mean']:.2f}% | "
                 f"{100*r['bit_accuracy_std']:.2f} | [{100*r['ci95_seed0'][0]:.2f}–{100*r['ci95_seed0'][1]:.2f}] | "
                 f"k{r['best_bit']} {100*r['best_bit_accuracy']:.2f}% | {100*r['full_key_success_mean']:.3f}% |")
    L += ["", "Bit k0 là bit cao nhất của khóa. `key` = khóa ở test chưa từng xuất hiện khi train; "
          "`iid` = khóa lấy ngẫu nhiên từ toàn bộ 2^16 cho mọi tập.", "",
          "## Đường học (MLP, split theo khóa)", "", "| Vòng | Số mẫu train | Bit acc | CI95 |", "|---|---|---|---|"]
    for r in results["learning_curve"]:
        L.append(f"| {r['rounds']} | {r['train_size']:,} | {100*r['bit_accuracy']:.2f}% | "
                 f"[{100*r['ci95'][0]:.2f}–{100*r['ci95'][1]:.2f}] |")
    L += ["", "## Tấn công cổ điển: vét cạn 2^16 khóa (known plaintext)", "",
          "| Vòng | Số cặp (P,C) | Khóa đúng nằm trong ứng viên | Số ứng viên TB | Max | Ra đúng 1 khóa | Phép mã hóa | Giây/lần |",
          "|---|---|---|---|---|---|---|---|"]
    for b in results["brute_force"]:
        L.append(f"| {b['rounds']} | {b['pairs']} | {100*b['true_key_in_candidates']:.0f}% | {b['mean_candidates']:.2f} | "
                 f"{b['max_candidates']} | {100*b['unique_key_rate']:.1f}% | {b['encryptions_per_attack']:,} | "
                 f"{b['seconds_per_attack']:.3f} |")
    L += ["", "## File dataset", ""]
    for d in results["datasets"]:
        L.append(f"- `{d['file']}` sha256 `{d['sha256'][:16]}…`")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--seeds", type=int, nargs="+", default=[11, 22, 33])
    a = ap.parse_args()
    tag = "_quick" if a.quick else ""
    results = run(a.quick, a.seeds, out_tag=tag)
    summary = summarize(results)
    results["summary"] = summary
    out = REPORT_DIR / f"saes_experiments{tag}.json"
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    cmd = "python -m track_a_cryptanalysis.saes_experiment" + (" --quick" if a.quick else "") + \
          ("" if a.seeds == [11, 22, 33] else " --seeds " + " ".join(map(str, a.seeds)))
    write_markdown(results, summary, REPORT_DIR / f"saes_experiments{tag}.md", cmd)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
