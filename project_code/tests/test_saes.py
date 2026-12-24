"""S-AES must match published worked examples before any cryptanalysis experiment."""
import numpy as np
import pytest

from track_a_cryptanalysis import saes


def test_published_example_musa_2003():
    # Musa, Schaefer, Wedig (Cryptologia 2003), worked example:
    # plaintext 0110 1111 0110 1011, key 1010 0111 0011 1011 -> 0000 0111 0011 1000
    assert saes.encrypt(0x6F6B, 0xA73B) == 0x0738


def test_published_key_schedule_musa_2003():
    # Same paper: w2 = 0001 1100, w3 = 0010 0111, w4 = 0111 0110, w5 = 0101 0001
    assert saes.expand_key(0xA73B) == (0xA73B, 0x1C27, 0x7651)


def test_sbox_is_permutation_and_gf():
    assert sorted(saes.SBOX) == list(range(16))
    assert saes.gf_mul(4, 0xF) == 0x9  # x^2 * (x^3+x^2+x+1) = x^3+1 mod x^4+x+1
    for a in range(16):
        assert saes.gf_mul(1, a) == a


@pytest.mark.parametrize("rounds", [1, 2])
def test_decrypt_inverts_encrypt(rounds):
    rng = np.random.default_rng(0)
    for pt, key in rng.integers(0, 1 << 16, size=(300, 2)):
        ct = saes.encrypt(int(pt), int(key), rounds)
        assert saes.decrypt(ct, int(key), rounds) == pt


@pytest.mark.parametrize("rounds", [1, 2])
def test_vectorised_matches_reference(rounds):
    rng = np.random.default_rng(1)
    pt = rng.integers(0, 1 << 16, size=2000, dtype=np.uint32)
    key = rng.integers(0, 1 << 16, size=2000, dtype=np.uint32)
    ct = saes.encrypt_np(pt, key, rounds)
    assert all(int(c) == saes.encrypt(int(p), int(k), rounds) for p, k, c in zip(pt, key, ct))


def test_encryption_is_a_permutation_for_fixed_key():
    pts = np.arange(1 << 16, dtype=np.uint32)
    ct = saes.encrypt_np(pts, np.full_like(pts, 0xA73B))
    assert len(np.unique(ct)) == 1 << 16
