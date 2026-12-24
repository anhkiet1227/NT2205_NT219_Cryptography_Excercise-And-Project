"""Simplified AES (S-AES), 16-bit block and key.

Specification: M. Musa, E. Schaefer, S. Wedig, "A Simplified AES Algorithm and Its
Linear and Differential Cryptanalyses", Cryptologia 27(2), 2003.
Educational cipher only: never use it to protect data.

State layout: 16-bit word n0 n1 n2 n3 (n0 = most significant nibble) is the 2x2
matrix [[n0, n2], [n1, n3]] (column-major, as in the paper).

`rounds` selects the variant used in the experiments:
  rounds=2  full S-AES: AddKey K0, round 1 (Sub, Shift, Mix, AddKey K1),
            final round (Sub, Shift, AddKey K2)
  rounds=1  reduced: AddKey K0, final round (Sub, Shift, AddKey K1)
"""
from __future__ import annotations

import numpy as np

SBOX = [0x9, 0x4, 0xA, 0xB, 0xD, 0x1, 0x8, 0x5, 0x6, 0x2, 0x0, 0x3, 0xC, 0xE, 0xF, 0x7]
INV_SBOX = [SBOX.index(i) for i in range(16)]
RCON1, RCON2 = 0x80, 0x30


def gf_mul(a: int, b: int) -> int:
    """Multiply in GF(2^4) modulo x^4 + x + 1."""
    r = 0
    for _ in range(4):
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x10:
            a ^= 0x13
    return r & 0xF


def _nibbles(s: int) -> list[int]:
    return [(s >> 12) & 0xF, (s >> 8) & 0xF, (s >> 4) & 0xF, s & 0xF]


def _word(n: list[int]) -> int:
    return (n[0] << 12) | (n[1] << 8) | (n[2] << 4) | n[3]


def sub_nib(s: int, box=SBOX) -> int:
    return _word([box[x] for x in _nibbles(s)])


def shift_rows(s: int) -> int:
    n = _nibbles(s)          # second row (n1, n3) is swapped
    return _word([n[0], n[3], n[2], n[1]])


def mix_columns(s: int) -> int:
    n0, n1, n2, n3 = _nibbles(s)
    return _word([n0 ^ gf_mul(4, n1), gf_mul(4, n0) ^ n1,
                  n2 ^ gf_mul(4, n3), gf_mul(4, n2) ^ n3])


def inv_mix_columns(s: int) -> int:
    n0, n1, n2, n3 = _nibbles(s)
    return _word([gf_mul(9, n0) ^ gf_mul(2, n1), gf_mul(2, n0) ^ gf_mul(9, n1),
                  gf_mul(9, n2) ^ gf_mul(2, n3), gf_mul(2, n2) ^ gf_mul(9, n3)])


def _g(w: int, rcon: int) -> int:
    rot = ((w << 4) | (w >> 4)) & 0xFF
    return (SBOX[rot >> 4] << 4 | SBOX[rot & 0xF]) ^ rcon


def expand_key(key: int) -> tuple[int, int, int]:
    w0, w1 = (key >> 8) & 0xFF, key & 0xFF
    w2 = w0 ^ _g(w1, RCON1)
    w3 = w2 ^ w1
    w4 = w2 ^ _g(w3, RCON2)
    w5 = w4 ^ w3
    return (w0 << 8) | w1, (w2 << 8) | w3, (w4 << 8) | w5


def encrypt(pt: int, key: int, rounds: int = 2) -> int:
    if rounds not in (1, 2):
        raise ValueError("rounds must be 1 or 2")
    k0, k1, k2 = expand_key(key)
    s = pt ^ k0
    if rounds == 2:
        s = mix_columns(shift_rows(sub_nib(s))) ^ k1
        return shift_rows(sub_nib(s)) ^ k2
    return shift_rows(sub_nib(s)) ^ k1


def decrypt(ct: int, key: int, rounds: int = 2) -> int:
    if rounds not in (1, 2):
        raise ValueError("rounds must be 1 or 2")
    k0, k1, k2 = expand_key(key)
    if rounds == 2:
        s = sub_nib(shift_rows(ct ^ k2), INV_SBOX)
        s = sub_nib(shift_rows(inv_mix_columns(s ^ k1)), INV_SBOX)
        return s ^ k0
    return sub_nib(shift_rows(ct ^ k1), INV_SBOX) ^ k0




# ---- vectorised version (numpy uint32 arrays) used by the dataset generator ----

_SBOX_NP = np.array(SBOX, dtype=np.uint32)
_MUL4 = np.array([gf_mul(4, x) for x in range(16)], dtype=np.uint32)


def _sub_np(s: np.ndarray) -> np.ndarray:
    return ((_SBOX_NP[(s >> 12) & 0xF] << 12) | (_SBOX_NP[(s >> 8) & 0xF] << 8)
            | (_SBOX_NP[(s >> 4) & 0xF] << 4) | _SBOX_NP[s & 0xF])


def _shift_np(s: np.ndarray) -> np.ndarray:
    return (s & 0xF0F0) | ((s & 0x000F) << 8) | ((s >> 8) & 0x000F)


def _mix_np(s: np.ndarray) -> np.ndarray:
    n0, n1, n2, n3 = (s >> 12) & 0xF, (s >> 8) & 0xF, (s >> 4) & 0xF, s & 0xF
    return (((n0 ^ _MUL4[n1]) << 12) | ((_MUL4[n0] ^ n1) << 8)
            | ((n2 ^ _MUL4[n3]) << 4) | (_MUL4[n2] ^ n3))


def _g_np(w: np.ndarray, rcon: int) -> np.ndarray:
    rot = ((w << 4) | (w >> 4)) & 0xFF
    return ((_SBOX_NP[rot >> 4] << 4) | _SBOX_NP[rot & 0xF]) ^ rcon


def expand_key_np(key: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    key = key.astype(np.uint32)
    w0, w1 = (key >> 8) & 0xFF, key & 0xFF
    w2 = w0 ^ _g_np(w1, RCON1)
    w3 = w2 ^ w1
    w4 = w2 ^ _g_np(w3, RCON2)
    w5 = w4 ^ w3
    return (w0 << 8) | w1, (w2 << 8) | w3, (w4 << 8) | w5


def encrypt_np(pt: np.ndarray, key: np.ndarray, rounds: int = 2) -> np.ndarray:
    if rounds not in (1, 2):
        raise ValueError("rounds must be 1 or 2")
    k0, k1, k2 = expand_key_np(key)
    s = pt.astype(np.uint32) ^ k0
    if rounds == 2:
        s = _mix_np(_shift_np(_sub_np(s))) ^ k1
        return _shift_np(_sub_np(s)) ^ k2
    return _shift_np(_sub_np(s)) ^ k1
