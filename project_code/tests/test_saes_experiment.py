"""Dataset S-AES: không lộ khóa giữa các tập, nhãn đúng là bit khóa, baseline cổ điển đúng."""
import numpy as np

from track_a_cryptanalysis import saes
from track_a_cryptanalysis import saes_experiment as ex

SIZES = {"train": 3000, "val": 500, "test": 500}


def test_key_split_has_disjoint_keys():
    ks = ex.split_keys(5)
    assert sum(len(v) for v in ks.values()) == 1 << 16
    assert not set(ks["train"]) & set(ks["test"])
    ds = ex.generate_dataset(2, "key", SIZES, seed=5)
    assert not set(ds["train"]["key"].tolist()) & set(ds["test"]["key"].tolist())


def test_samples_are_real_encryptions_and_labels_are_key_bits():
    ds = ex.generate_dataset(1, "iid", SIZES, seed=3)["test"]
    for p, c, k in list(zip(ds["pt"], ds["ct"], ds["key"]))[:200]:
        assert saes.encrypt(int(p), int(k), 1) == int(c)
    X, y = ex.features(ds), ex.labels(ds)
    assert X.shape == (500, 32) and y.shape == (500, 16)
    k0 = int(ds["key"][0])
    assert y[0].tolist() == [float((k0 >> (15 - i)) & 1) for i in range(16)]


def test_generation_is_reproducible():
    a = ex.generate_dataset(2, "key", SIZES, seed=9)
    b = ex.generate_dataset(2, "key", SIZES, seed=9)
    assert all(np.array_equal(a[s][f], b[s][f]) for s in a for f in a[s])


def test_brute_force_always_contains_true_key():
    r = ex.brute_force(rounds=2, n_pairs=2, trials=3, seed=1)
    assert r["true_key_in_candidates"] == 1.0
    assert r["mean_candidates"] >= 1


def test_bit_metrics_chance_for_random_predictions():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, (4000, 16)).astype(np.float32)
    pred = rng.integers(0, 2, (4000, 16)).astype(np.float32)
    m = ex.bit_metrics(pred, y, rng, n_boot=200)
    assert abs(m["bit_accuracy"] - 0.5) < 0.01
    assert m["ci95"][0] < 0.5 < m["ci95"][1]
