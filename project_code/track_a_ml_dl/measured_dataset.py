"""
Track A: dataset built from black-box measurements.

Each sample = one randomly generated lab service (track_b_pentest.blackbox_service) audited
through its public API by the Track B probes. The 22 features and the 64-step trace are
what the probes measured; the class label is the service's ground truth and is used only
as the training/test target.

Splits are by service, never by row:
  train / val / test : in-distribution variants, every sample a different service and seed
  ood                : variant families and settings never used for training
                       (see OOD_RULES), to test generalisation
  multi              : services with two weaknesses at once (evaluation only)
"""

from __future__ import annotations

import gzip
import hashlib
import json
import multiprocessing as mp
import subprocess
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from track_a_ml_dl.dataset_builder import (
    AES_10_VULNERABILITIES_CATALOG,
    CLASS_DESCRIPTIONS,
    CLASS_LABELS,
    FEATURE_NAMES,
)

SPLITS = ("train", "val", "test", "ood", "multi")

# Variant families / settings held out of training (evaluated only in the OOD split).
OOD_RULES = {
    0: "secure GCM with a 96-bit tag (training sees only 128-bit tags)",
    2: "static non-zero IV (training sees only the all-zero IV)",
    3: "sequential IV with step 8 (training sees steps 1, 2, 4)",
    5: "weak timing leak: 15-39 MAC rounds on the slow path (training: 40-150)",
    6: "GCM nonce counter that resets (training: small nonce pool)",
    7: "CTR counter pool (training: one fixed counter block)",
    8: "full tag issued but truncated tags accepted (training: short tag issued)",
    9: "zero-padded password as key (training: MD5/SHA-1/SHA-256 of password)",
    "all": "network/load jitter of 60 us on every request (training: 0 or 20 us)",
}


def is_ood(cfg) -> bool:
    if cfg.jitter_us >= 60.0:
        return True
    lab = cfg.labels[0]
    v = cfg.variant
    return (
        (lab == 0 and v == "secure_gcm_tag96")
        or (lab == 2 and v == "cbc_static_const_iv")
        or (lab == 3 and v.endswith("step8"))
        or (lab == 5 and cfg.mac_rounds < 40)
        or (lab == 6 and "counter_reset" in v)
        or (lab == 7 and "pool" in v)
        or (lab == 8 and "accepts_truncated" in v)
        or (lab == 9 and v.endswith("zero_pad16"))
    )


def _sample_for_split(label: int, seed: int, want_ood: bool):
    from track_b_pentest.blackbox_service import sample_service_config

    for attempt in range(500):
        s = seed * 1000 + attempt
        cfg = sample_service_config(label, np.random.default_rng(s), seed=s)
        if is_ood(cfg) == want_ood:
            return cfg
    raise RuntimeError(f"could not sample label={label} ood={want_ood}")


def _audit_one(job: Tuple[str, int, int, bool, Optional[str], int]) -> Dict[str, Any]:
    split, label, seed, keep_log, log_dir, timing_n = job
    from track_b_pentest.blackbox_service import BlackBoxAESService, sample_multi_bug_config
    from track_b_pentest.probes import ProbeBudget, extra_measurements, run_blackbox_audit

    if split == "multi":
        cfg = sample_multi_bug_config(np.random.default_rng(seed), seed=seed)
    else:
        cfg = _sample_for_split(label, seed, want_ood=(split == "ood"))
    with BlackBoxAESService(cfg) as svc:
        audit = run_blackbox_audit("127.0.0.1", svc.port, budget=ProbeBudget(timing_samples_per_class=timing_n), seed=seed)
    if not audit["complete"]:
        raise RuntimeError(f"incomplete audit for seed {seed}: {audit['incomplete_reasons']}")
    log_path = None
    if keep_log and log_dir:
        log_path = Path(log_dir) / f"{split}_{cfg.labels[0]:02d}_{seed}.jsonl.gz"
        with gzip.open(log_path, "wt", encoding="utf-8") as fh:
            fh.write(json.dumps({"service_config": cfg.public_summary()}) + "\n")
            for e in audit["log"]:
                fh.write(json.dumps({"req_id": e.req_id, "probe": e.probe, "request": e.request,
                                     "response": e.response, "rtt_us": e.rtt_us}) + "\n")
    findings = [f["class_id"] for f in audit["findings"]]
    return {
        "split": split,
        "label": int(cfg.labels[0]),
        "labels_all": list(cfg.labels),
        "seed": int(cfg.seed),
        "variant": cfg.variant,
        "mode": cfg.mode,
        "jitter_us": cfg.jitter_us,
        "config_fingerprint": hashlib.sha256(json.dumps(cfg.public_summary(), sort_keys=True).encode() + cfg.key).hexdigest()[:16],
        "features": audit["features_22"].astype(np.float32),
        "trace": audit["trace_64"].astype(np.float32),
        "extra": extra_measurements(audit["evidence"]),
        "rule_findings": findings,
        "rule_primary": findings[0] if findings else 0,
        "requests": audit["requests_used"],
        "duration_s": audit["duration_s"],
        "log_path": str(log_path) if log_path else None,
    }


def _git_commit(root: Path) -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    except Exception:
        return "unknown"


def build_measured_dataset(
    data_dir: Path,
    samples_per_class: int = 160,
    ood_per_class: int = 40,
    multi_samples: int = 20,
    seed: int = 42,
    workers: int = 3,
    timing_samples_per_class: int = 100,
    logs_per_class_split: int = 2,
    log_fn=print,
) -> Dict[str, Any]:
    """Audit random services and save the measured dataset (npz + csv + metadata) under data/processed/measured/."""
    proc = data_dir / "processed" / "measured"
    log_dir = proc / "logs"
    proc.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    for old in log_dir.glob("*.jsonl.gz"):
        old.unlink()

    rng = np.random.default_rng(seed)
    n_train = int(round(samples_per_class * 0.70))
    n_val = int(round(samples_per_class * 0.15))
    jobs = []
    seeds_used = set()

    def new_seed() -> int:
        while True:
            s = int(rng.integers(1, 2**31 - 1))
            if s not in seeds_used:
                seeds_used.add(s)
                return s

    for label in range(len(CLASS_LABELS)):
        for i in range(samples_per_class):
            split = "train" if i < n_train else "val" if i < n_train + n_val else "test"
            keep = (split != "val") and (i in (0, 1) or i == n_train + n_val) and logs_per_class_split > 0
            jobs.append((split, label, new_seed(), keep, str(log_dir), timing_samples_per_class))
        for i in range(ood_per_class):
            jobs.append(("ood", label, new_seed(), i < logs_per_class_split, str(log_dir), timing_samples_per_class))
    for i in range(multi_samples):
        jobs.append(("multi", -1, new_seed(), i < logs_per_class_split, str(log_dir), timing_samples_per_class))

    log_fn(f"[Track A] Đo {len(jobs)} service hộp đen ({workers} tiến trình song song)...")
    t0 = time.perf_counter()
    rows: List[Dict[str, Any]] = []
    ctx = mp.get_context("spawn")
    with ctx.Pool(workers) as pool:
        for k, row in enumerate(pool.imap_unordered(_audit_one, jobs, chunksize=4), 1):
            rows.append(row)
            if k % 200 == 0 or k == len(jobs):
                log_fn(f"  {k}/{len(jobs)} mẫu, {time.perf_counter() - t0:.0f} s")
    elapsed = time.perf_counter() - t0
    rows.sort(key=lambda r: (SPLITS.index(r["split"]), r["label"], r["seed"]))

    # Leakage checks: no seed or service fingerprint shared between splits.
    by_split = {s: {r["seed"] for r in rows if r["split"] == s} for s in SPLITS}
    fp_split = {s: {r["config_fingerprint"] for r in rows if r["split"] == s} for s in SPLITS}
    overlaps = {f"{a}&{b}": len(by_split[a] & by_split[b]) + len(fp_split[a] & fp_split[b])
                for i, a in enumerate(SPLITS) for b in SPLITS[i + 1:]}
    assert all(v == 0 for v in overlaps.values()), overlaps

    X_tab = np.vstack([r["features"] for r in rows]).astype(np.float32)
    X_seq = np.vstack([r["trace"] for r in rows]).astype(np.float32)
    y = np.array([r["label"] if r["split"] != "multi" else r["labels_all"][0] for r in rows], dtype=np.int64)
    extra_names = sorted(rows[0]["extra"].keys())
    X_extra = np.array([[float(r["extra"][k]) for k in extra_names] for r in rows], dtype=np.float32)

    npz_path = proc / "aes_dataset_tensors.npz"
    np.savez_compressed(
        npz_path,
        X_tab=X_tab, X_seq=X_seq, y=y, X_extra=X_extra,
        split=np.array([r["split"] for r in rows]),
        seed=np.array([r["seed"] for r in rows], dtype=np.int64),
        variant=np.array([r["variant"] for r in rows]),
        labels_all=np.array([";".join(map(str, r["labels_all"])) for r in rows]),
        rule_primary=np.array([r["rule_primary"] for r in rows], dtype=np.int64),
        rule_findings=np.array([";".join(map(str, r["rule_findings"])) for r in rows]),
        feature_names=np.array(FEATURE_NAMES),
        extra_names=np.array(extra_names),
        class_names=np.array([CLASS_LABELS[i] for i in range(len(CLASS_LABELS))]),
    )
    df = pd.DataFrame(X_tab, columns=FEATURE_NAMES)
    for k_i, k in enumerate(extra_names):
        df[f"x_{k}"] = X_extra[:, k_i]
    meta_cols = ["split", "label", "labels_all", "seed", "variant", "mode", "jitter_us", "rule_primary",
                 "rule_findings", "requests", "duration_s"]
    for c in meta_cols:
        df[c] = [";".join(map(str, r[c])) if isinstance(r[c], list) else r[c] for r in rows]
    df["class_name"] = [CLASS_LABELS[int(v)] for v in y]
    df["is_vulnerable"] = (y != 0).astype(int)
    csv_path = proc / "aes_vulnerability_dataset.csv"
    df.to_csv(csv_path, index=False)

    (proc / "aes_10_vulnerabilities_catalog.json").write_text(
        json.dumps(AES_10_VULNERABILITIES_CATALOG, indent=2, ensure_ascii=False), encoding="utf-8")

    def sha(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    counts = {s: dict(sorted(Counter(r["label"] for r in rows if r["split"] == s).items())) for s in SPLITS}
    meta = {
        "dataset": "measured_blackbox_v1",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "generator_commit": _git_commit(data_dir.parent),
        "command": "python -m track_a_ml_dl.measured_dataset (run from project_code/)",
        "seed": seed,
        "samples_per_class": samples_per_class,
        "ood_per_class": ood_per_class,
        "multi_samples": multi_samples,
        "timing_samples_per_class_per_batch": timing_samples_per_class,
        "workers": workers,
        "elapsed_s": round(elapsed, 1),
        "total_samples": len(rows),
        "total_requests": int(sum(r["requests"] for r in rows)),
        "counts_by_split_and_label": counts,
        "variants_by_split": {s: dict(Counter(r["variant"] for r in rows if r["split"] == s).most_common()) for s in SPLITS},
        "ood_rules": {str(k): v for k, v in OOD_RULES.items()},
        "leakage_check": {"seed_or_service_overlap_between_splits": overlaps},
        "num_classes": len(CLASS_LABELS),
        "num_features": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "extra_names": extra_names,
        "seq_length": int(X_seq.shape[1]),
        "classes": {str(k): v for k, v in CLASS_LABELS.items()},
        "class_descriptions": {str(k): v for k, v in CLASS_DESCRIPTIONS.items()},
        "files": {
            "npz": {"path": str(npz_path.relative_to(data_dir.parent)), "sha256": sha(npz_path)},
            "csv": {"path": str(csv_path.relative_to(data_dir.parent)), "sha256": sha(csv_path)},
        },
        "sample_logs": sorted(str(Path(r["log_path"]).relative_to(data_dir.parent)) for r in rows if r["log_path"]),
        "note": "Feature values are probe measurements of lab services; labels are used only as targets.",
    }
    (proc / "dataset_metadata.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    log_fn(f"[Track A] Xong: {len(rows)} mẫu đo thật trong {elapsed:.0f} s -> {npz_path}")
    return meta


def main() -> None:
    import argparse
    import sys

    root = Path(__file__).resolve().parents[1]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    ap = argparse.ArgumentParser(description="Build the measured black-box dataset")
    ap.add_argument("--data-dir", type=Path, default=root / "data")
    ap.add_argument("--per-class", type=int, default=200)
    ap.add_argument("--ood-per-class", type=int, default=40)
    ap.add_argument("--multi", type=int, default=20)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--timing-samples", type=int, default=100)
    a = ap.parse_args()
    build_measured_dataset(a.data_dir, a.per_class, a.ood_per_class, a.multi, a.seed, a.workers, a.timing_samples)


if __name__ == "__main__":
    main()
