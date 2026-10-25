#!/usr/bin/env python3
"""Minimal Python ctypes example for libaeslab.so / aeslab.dll."""
from __future__ import annotations
import ctypes as C
import os, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if sys.platform.startswith("win"):
    candidates = [HERE / "aeslab.dll", HERE.parent / "build" / "Release" / "aeslab.dll"]
elif sys.platform == "darwin":
    candidates = [HERE / "libaeslab.dylib", HERE.parent / "build" / "libaeslab.dylib"]
else:
    candidates = [HERE / "libaeslab.so", HERE.parent / "build" / "libaeslab.so"]
libpath = next((p for p in candidates if p.exists()), Path(os.environ.get("AESLAB_LIBRARY", candidates[0])))
lib = C.CDLL(str(libpath))

U8P = C.POINTER(C.c_uint8)
lib.aeslab_run.argtypes = [
    C.c_char_p, C.c_char_p,
    U8P, C.c_size_t, U8P, C.c_size_t, U8P, C.c_size_t,
    U8P, C.c_size_t, U8P, C.c_size_t, U8P, C.c_size_t, U8P, C.c_size_t,
    C.c_int, C.c_int, C.c_int, C.c_int,
    C.POINTER(U8P), C.POINTER(C.c_size_t), C.c_char_p, C.c_size_t,
]
lib.aeslab_run.restype = C.c_int
lib.aeslab_free_buffer.argtypes = [C.c_void_p]


def ptr(data: bytes):
    if not data:
        return None, None
    arr = (C.c_uint8 * len(data)).from_buffer_copy(data)
    return arr, C.cast(arr, U8P)


def run(mode: str, operation: str, *, key=b"", xts_key=b"", data=b"", iv=b"", nonce=b"", tweak=b"", aad=b"", has_prefix=True, segment=128, tag=16, ccm_nonce_len=13) -> bytes:
    holders=[]
    vals=[]
    for b in (key, xts_key, data, iv, nonce, tweak, aad):
        h,p=ptr(b); holders.append(h); vals.append(p)
    out=U8P(); outlen=C.c_size_t(); err=C.create_string_buffer(1024)
    rc=lib.aeslab_run(
        mode.encode(),operation.encode(),
        vals[0],len(key), vals[1],len(xts_key), vals[2],len(data),
        vals[3],len(iv), vals[4],len(nonce), vals[5],len(tweak), vals[6],len(aad),
        int(has_prefix),segment,tag,ccm_nonce_len,
        C.byref(out),C.byref(outlen),err,len(err)
    )
    if rc:
        raise RuntimeError(err.value.decode(errors="replace"))
    try:
        return C.string_at(out,outlen.value) if outlen.value else b""
    finally:
        if out: lib.aeslab_free_buffer(out)


if __name__ == "__main__":
    key=bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce=bytes.fromhex("00112233445566778899aabb")
    token=run("GCM","encrypt",key=key,data=b"Hello from Python -> C++ shared library",nonce=nonce,aad=b"demo")
    print("token:",token.hex())
    plain=run("GCM","decrypt",key=key,data=token,aad=b"demo",has_prefix=True)
    print("plain:",plain)
