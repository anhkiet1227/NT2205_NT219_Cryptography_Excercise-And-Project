"""Prompt 3 checks: services are real black boxes and each weakness is real behaviour."""

import json
import socket

import numpy as np
import pytest

from track_a_ml_dl.dataset_builder import CLASS_LABELS
from track_b_pentest.blackbox_service import (
    BlackBoxAESService,
    CryptoCore,
    _Reject,
    recv_frame,
    sample_multi_bug_config,
    sample_service_config,
    send_frame,
)

PT = b"role=user;name=alice;" + b"A" * 32 + b"|tail-0123456789"


class Client:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.seen = []

    def call(self, req):
        send_frame(self.s, req)
        resp = recv_frame(self.s)
        self.seen.append(resp)
        return resp

    def enc(self, pt=PT):
        return self.call({"op": "encrypt", "pt": pt.hex()})["token"]

    def dec(self, tok):
        return self.call({"op": "decrypt", "token": tok})

    def close(self):
        send_frame(self.s, {"op": "close"})
        self.s.close()


def svc(label, seed=1):
    return BlackBoxAESService(sample_service_config(label, np.random.default_rng(seed), seed=seed))


def flip(hexstr, idx, mask=0x01):
    b = bytearray(bytes.fromhex(hexstr))
    b[idx] ^= mask
    return b.hex()


@pytest.mark.parametrize("label", range(11))
def test_no_label_leaks_in_any_response(label):
    """Scan every response for class names, class ids, mode or variant names."""
    for seed in range(3):
        with svc(label, seed) as s:
            c = Client(s.port)
            c.call({"op": "hello"})
            tok = c.enc()
            c.dec(tok)
            c.dec({**tok, "ct": flip(tok["ct"], 0)})
            c.call({"op": "bogus"})
            c.close()
            # Hex payloads ("token", "pt") can spell short words like "ecb" by chance; scan the rest.
            meta = [{k: v for k, v in r.items() if k not in ("token", "pt")} for r in c.seen]
            blob = json.dumps(meta).lower()
            assert all(set(r) <= {"ok", "service", "api", "token", "pt", "error"} for r in c.seen)
            forbidden = [n.lower() for n in CLASS_LABELS.values()]
            forbidden += [s.cfg.variant.lower(), s.cfg.mode.lower(), "expected", "profile", "label", "class", "vuln"]
            for word in forbidden:
                assert word not in blob, f"label {label}: response leaks {word!r}"
            hello = c.seen[0]
            assert set(hello) == {"ok", "service", "api"}


def test_round_trip_all_classes():
    rng = np.random.default_rng(0)
    for label in range(11):
        for i in range(5):
            core = CryptoCore(sample_service_config(label, rng, seed=i))
            tok = core.encrypt(PT)
            assert core.decrypt(tok["iv"], tok["ct"], tok["tag"]) == PT


def test_secure_services_reject_tampering_and_truncation():
    for seed in range(6):
        with svc(0, seed) as s:
            c = Client(s.port)
            tok = c.enc()
            assert not c.dec({**tok, "ct": flip(tok["ct"], 3)})["ok"]
            assert not c.dec({**tok, "tag": flip(tok["tag"], 0)})["ok"]
            assert not c.dec({**tok, "tag": tok["tag"][:8]})["ok"]
            ivs = {c.enc()["iv"] for _ in range(20)}
            assert len(ivs) == 20
            c.close()


def test_ecb_repeats_blocks():
    with svc(1) as s:
        c = Client(s.port)
        tok = c.enc(b"B" * 64)
        ct = bytes.fromhex(tok["ct"])
        blocks = [ct[i:i + 16] for i in range(0, 64, 16)]
        assert len(set(blocks)) == 1 and tok["iv"] == ""
        c.close()


def test_static_and_sequential_iv():
    with svc(2) as s:
        c = Client(s.port)
        assert len({c.enc()["iv"] for _ in range(10)}) == 1
        c.close()
    with svc(3) as s:
        c = Client(s.port)
        ivs = [int(c.enc()["iv"], 16) for _ in range(10)]
        diffs = {b - a for a, b in zip(ivs, ivs[1:])}
        assert len(diffs) == 1 and diffs.pop() == s.cfg.iv_step
        c.close()


def test_padding_oracle_distinct_errors_and_mac_reject():
    with svc(4) as s:
        c = Client(s.port)
        tok = c.enc()
        errs = set()
        for g in range(256):
            b = bytearray(bytes.fromhex(tok["ct"]))
            b[-17] ^= g
            if g:
                errs.add(c.dec({**tok, "ct": b.hex()}).get("error"))
        assert {"padding_error", "mac_error"} <= errs
        c.close()


def test_timing_service_returns_early_on_bad_padding():
    cfg = sample_service_config(5, np.random.default_rng(3), seed=3)
    assert cfg.padding_timing_leak and cfg.error_style == "generic"
    core = CryptoCore(cfg)
    calls = []
    orig = core._mac
    core._mac = lambda d: calls.append(1) or orig(d)
    tok = core.encrypt(PT)
    calls.clear()
    bad = bytearray(tok["ct"])
    bad[-17] ^= 0x55  # corrupt the padding byte
    with pytest.raises(_Reject):
        core.decrypt(tok["iv"], bytes(bad), b"")
    assert calls == []  # no MAC on bad padding: the real early-exit bug


def test_nonce_and_keystream_reuse():
    for label in (6, 7):
        with svc(label) as s:
            c = Client(s.port)
            p1, p2 = b"\x00" * 48, b"\xff" * 48
            toks = [c.enc(p1), c.enc(p2)] + [c.enc(p1 if i % 2 else p2) for i in range(10)]
            by_iv = {}
            for i, t in enumerate(toks):
                by_iv.setdefault(t["iv"], []).append(i)
            assert any(len(v) > 1 for v in by_iv.values())
            c.close()


def test_truncated_tag_really_accepted():
    for seed in range(20):
        cfg = sample_service_config(8, np.random.default_rng(seed), seed=seed)
        if cfg.min_accepted_tag_len < cfg.tag_len:
            break
    with BlackBoxAESService(cfg) as s:
        c = Client(s.port)
        tok = c.enc()
        short = tok["tag"][: 2 * cfg.min_accepted_tag_len]
        assert c.dec({**tok, "tag": short})["ok"]
        c.close()


def test_weak_kdf_key_is_derived_from_password():
    cfg = sample_service_config(9, np.random.default_rng(5), seed=5)
    assert cfg.password and cfg.kdf != "random"


def test_bitflip_accepted_without_mac():
    with svc(10) as s:
        c = Client(s.port)
        tok = c.enc()
        r = c.dec({**tok, "iv": flip(tok["iv"], 5, 0x20)})
        assert r["ok"] and bytes.fromhex(r["pt"])[5] == PT[5] ^ 0x20
        c.close()


def test_multi_bug_services_round_trip():
    for seed in range(4):
        cfg = sample_multi_bug_config(np.random.default_rng(seed), seed=seed)
        assert len(cfg.labels) == 2
        core = CryptoCore(cfg)
        tok = core.encrypt(PT)
        assert core.decrypt(tok["iv"], tok["ct"], tok["tag"]) == PT


def test_services_bind_localhost_only():
    with pytest.raises(ValueError):
        BlackBoxAESService(sample_service_config(0, np.random.default_rng(0)), host="0.0.0.0")
