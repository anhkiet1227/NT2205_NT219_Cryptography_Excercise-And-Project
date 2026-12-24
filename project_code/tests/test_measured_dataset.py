"""Prompt 5 checks: features come from probe measurements, splits never share a service."""

import ast
import json
from pathlib import Path

import numpy as np
import pytest

from track_a_ml_dl.measured_dataset import OOD_RULES, build_measured_dataset, is_ood

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def tiny(tmp_path_factory):
    d = tmp_path_factory.mktemp("mds") / "data"
    meta = build_measured_dataset(d, samples_per_class=7, ood_per_class=1, multi_samples=2,
                                  workers=2, timing_samples_per_class=40, log_fn=lambda *_: None)
    z = np.load(d / "processed" / "measured" / "aes_dataset_tensors.npz", allow_pickle=False)
    return d, meta, z


def test_splits_do_not_share_services(tiny):
    _, meta, z = tiny
    assert all(v == 0 for v in meta["leakage_check"]["seed_or_service_overlap_between_splits"].values())
    split = z["split"]
    seeds = {s: set(z["seed"][split == s]) for s in ("train", "val", "test", "ood", "multi")}
    assert not (seeds["train"] & seeds["test"]) and not (seeds["train"] & seeds["ood"])


def test_shapes_and_values(tiny):
    _, meta, z = tiny
    n = meta["total_samples"]
    assert z["X_tab"].shape == (n, 22) and z["X_seq"].shape == (n, 64)
    assert np.isfinite(z["X_tab"]).all() and np.isfinite(z["X_seq"]).all()
    assert set(z["y"]) == set(range(11))


def test_ood_split_only_holds_held_out_variants():
    from track_b_pentest.blackbox_service import sample_service_config

    seen_ood = 0
    for label in range(11):
        for s in range(60):
            cfg = sample_service_config(label, np.random.default_rng(s), seed=s)
            seen_ood += is_ood(cfg)
    assert seen_ood > 0 and len(OOD_RULES) >= 9


def test_feature_path_never_reads_the_label():
    """The audit job must build features from run_blackbox_audit output only."""
    src = (ROOT / "track_a_ml_dl" / "measured_dataset.py").read_text()
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "_audit_one")
    body = ast.unparse(fn)
    ret = next(n.value for n in ast.walk(fn) if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict))
    vals = {k.value: ast.unparse(v) for k, v in zip(ret.keys, ret.values)}
    for key in ("features", "trace", "extra"):
        assert vals[key].startswith(("audit[", "extra_measurements(audit[")) and "label" not in vals[key], vals[key]
    assert "run_blackbox_audit('127.0.0.1'" in body


def test_metadata_records_hashes(tiny):
    d, meta, _ = tiny
    m = json.loads((d / "processed" / "measured" / "dataset_metadata.json").read_text())
    assert len(m["files"]["npz"]["sha256"]) == 64 and m["dataset"] == "measured_blackbox_v1"
