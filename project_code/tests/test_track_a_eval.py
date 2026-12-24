"""Prompt 6 checks: trainer reads the measured dataset and its fixed split; reports are consistent."""

import json
from pathlib import Path

import numpy as np

from track_a_ml_dl.trainer_evaluator import _bootstrap_ci, resolve_dataset_path

ROOT = Path(__file__).resolve().parents[1]


def test_measured_dataset_is_default_and_has_fixed_split():
    p = resolve_dataset_path(ROOT / "data")
    assert p.parts[-2] == "measured" and p.exists()
    z = np.load(p)
    assert {"train", "val", "test", "ood"} <= set(z["split"])


def test_bootstrap_ci_contains_point_estimate():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 11, 300)
    pred = np.where(rng.random(300) < 0.9, y, (y + 1) % 11)
    ci = _bootstrap_ci(y, pred, seed=1, n_boot=300)
    acc = float(np.mean(y == pred))
    assert ci["accuracy"][0] <= acc <= ci["accuracy"][1]


def test_saved_summary_uses_measured_split_and_reports_ood():
    s = json.loads((ROOT / "outputs" / "saved_models" / "evaluation_summary.json").read_text())
    assert s["dataset_splits"]["split_method"].startswith("per-service")
    z = np.load(resolve_dataset_path(ROOT / "data"))
    assert s["dataset_splits"]["test_samples"] == int((z["split"] == "test").sum())
    for m in s["models"].values():
        assert "ood" in m and "test_ci95" in m


def test_random_label_control_is_near_chance():
    b = json.loads((ROOT / "outputs" / "reports" / "track_a_baselines.json").read_text())
    assert b["random_label_control"]["test"]["accuracy"] < 0.2
