"""Educational SHA-256 length-extension simulator (local-only, no HTTP endpoint).

Implements SHA-256 compression solely to continue from a known digest. Do not
use this implementation in production authentication systems.
"""
from __future__ import annotations
import hashlib
import hmac
import os
from dataclasses import dataclass

_MASK = 0xffffffff
_K = (
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)

def glue_padding(byte_length: int) -> bytes:
    if not 0 <= byte_length < (1 << 61):
        raise ValueError('Unsupported SHA-256 message length')
    zeros = (56 - (byte_length + 1) % 64) % 64
    return b'\x80' + b'\x00' * zeros + (byte_length * 8).to_bytes(8, 'big')

def _ror(x: int, n: int) -> int:
    return ((x >> n) | (x << (32-n))) & _MASK

def _compress(state: tuple[int,...], chunk: bytes) -> tuple[int,...]:
    if len(chunk) != 64:
        raise ValueError('SHA-256 compression needs 64-byte blocks')
    w = [int.from_bytes(chunk[i:i+4], 'big') for i in range(0, 64, 4)]
    for i in range(16, 64):
        s0 = _ror(w[i-15], 7) ^ _ror(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = _ror(w[i-2], 17) ^ _ror(w[i-2], 19) ^ (w[i-2] >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & _MASK)
    a,b,c,d,e,f,g,h = state
    for i in range(64):
        big1 = _ror(e,6) ^ _ror(e,11) ^ _ror(e,25)
        choose = (e & f) ^ ((~e) & g)
        t1 = (h + big1 + choose + _K[i] + w[i]) & _MASK
        big0 = _ror(a,2) ^ _ror(a,13) ^ _ror(a,22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        t2 = (big0 + majority) & _MASK
        a,b,c,d,e,f,g,h = ((t1+t2)&_MASK,a,b,c,(d+t1)&_MASK,e,f,g)
    return tuple((s+x)&_MASK for s,x in zip(state, (a,b,c,d,e,f,g,h)))

def extend_sha256(known_digest_hex: str, original_size_guess: int, suffix: bytes) -> tuple[bytes, str]:
    """Continue SHA-256 from final chaining value; return glue and forged digest.

    original_size_guess is length of the *entire original hashed input*,
    including unknown prefix key, in bytes.
    """
    digest = bytes.fromhex(known_digest_hex)
    if len(digest) != 32:
        raise ValueError('Need 32-byte SHA-256 digest in hex')
    glue = glue_padding(original_size_guess)
    processed = original_size_guess + len(glue)
    new_len = processed + len(suffix)
    remainder = suffix + glue_padding(new_len)
    state = tuple(int.from_bytes(digest[i:i+4], 'big') for i in range(0, 32, 4))
    for j in range(0, len(remainder), 64):
        state = _compress(state, remainder[j:j+64])
    return glue, b''.join(s.to_bytes(4,'big') for s in state).hex()

@dataclass(frozen=True)
class Evaluation:
    accepted: bool
    role: str
    admin: bool
    reason: str

class TokenDemo:
    """Toy web authorization service; intentionally flawed raw prefix-MAC option."""
    def __init__(self, key: bytes | None = None):
        self._key = key if key is not None else os.urandom(16)
        if not self._key:
            raise ValueError('Key cannot be empty')
        self.original = b'user=student&role=viewer&note=lab'

    @property
    def secret_length_for_instructor(self) -> int:
        return len(self._key)

    def issue(self, secure: bool = False) -> tuple[bytes, str]:
        return self.original, self._mac(self.original, secure)

    def _mac(self, data: bytes, secure: bool) -> str:
        return (hmac.new(self._key, data, hashlib.sha256).hexdigest() if secure
                else hashlib.sha256(self._key + data).hexdigest())

    @staticmethod
    def _role(data: bytes) -> str:
        # Deliberately unsafe web-app parsing: last duplicate role wins.
        role = 'missing'
        for field in data.split(b'&'):
            k, sep, v = field.partition(b'=')
            if sep and k == b'role':
                role = v.decode('ascii', errors='replace')
        return role

    def verify(self, message: bytes, tag_hex: str, secure: bool = False) -> Evaluation:
        try:
            supplied = bytes.fromhex(tag_hex)
        except ValueError:
            return Evaluation(False, 'not evaluated', False, 'Malformed tag')
        good = hmac.compare_digest(supplied, bytes.fromhex(self._mac(message, secure)))
        if not good:
            return Evaluation(False, 'not evaluated', False, 'Cryptographic tag rejected')
        role = self._role(message)
        return Evaluation(True, role, role == 'admin', 'Accepted; toy parser trusts last role')

    def attacker_forge(self, issued_message: bytes, issued_tag: str, guess_key_bytes: int,
                       suffix: bytes = b'&role=admin') -> tuple[bytes,str,bytes]:
        if not 0 <= guess_key_bytes <= 256:
            raise ValueError('Key length guess must be 0..256 bytes')
        glue, new_tag = extend_sha256(issued_tag, guess_key_bytes + len(issued_message), suffix)
        return issued_message + glue + suffix, new_tag, glue
