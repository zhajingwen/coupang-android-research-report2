#!/usr/bin/env python3
"""
enc_prefix.py - pure-Python port of the STRAIGHT-LINE PREFIX of Coupang's `enc`
byte encoder (the transform behind the s1 token's `serialize`/M buffer).

This is a byte-exact reconstruction of writes 0..289 of the in-place encoder in
libcdssdk.so (`enc`), recovered dynamically with a chosen-plaintext oracle and a
per-write memory-snapshot tracer (see README.md / ROUNDS.md). Verified 60/60
byte-exact against the live native routine on an emulator, and self-tests offline
against `prefix_vectors.json` (12 vectors) with NO device required.

Scope / honesty:
  * This ports the straight-line PREFIX only: injected 32-byte input -> `state289`
    (the state after the 10th round, where the first DATA-DEPENDENT branch begins).
  * The remaining data-dependent TAIL (writes 289+, native +0x162450..+0x162be0,
    ending in a reducing SBOX) is NOT ported here.
  * `enc`'s 32-byte INPUT is a 4th internal hash not yet derived from public data.
  So this does not by itself reproduce s1 end-to-end; it is the cryptanalytic core
  of the encoder, fully decoded and verifiable.

Decoded structure (every round followed by the no-zero rule `nz(x)=x or 1`, which
is why the two SBOX rounds are never fed a zero byte):
  0. swap bytes[0] and bytes[31]
  1. s[i] = nz(s[i] ^ K1[i])
  2. s[i] = nz(s[i] ^ K2[i])            # K2 = index ramp 00..1f
  3. s[i] = nz(S1[s[i]])               # position-independent SBOX
  4. s[i] = nz(s[i] ^ s[i-1])          # XOR diffusion chain (s[-1]=0)
  5. s[i] = nz((s[i] + s[i-1]) & 0xff) # ADD diffusion chain (s[-1]=0)
  6. swap adjacent pairs (0<->1, 2<->3, ... 30<->31)
  7. s[i] = nz(S2[s[i]])               # position-independent SBOX
  8. s[i] = nz(s[i] ^ 0xff)            # bitwise NOT
  9. s[i] = nz((s[i] + FIB[i]) & 0xff) # add Fibonacci-mod-256 constant
"""
import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_params(path=None):
    with open(path or os.path.join(_HERE, "decoded_params.json")) as fh:
        p = json.load(fh)
    K1 = bytes.fromhex(p["round1_15e9cc_XOR_K1"])
    K2 = bytes.fromhex(p["round2_15e874_XOR_K2_ramp"])
    FIB = bytes.fromhex(p["round9_15e8c8_ADD_fibonacci_mod256"])
    S1 = {int(k): v for k, v in p["round3_15e8f4_SBOX_S1"].items()}
    S2 = {int(k): v for k, v in p["round7_15e920_SBOX_S2"].items()}
    return K1, K2, FIB, S1, S2


K1, K2, FIB, S1, S2 = _load_params()


def _nz(x):
    """No-zero invariant applied after every round: a zero byte becomes 1."""
    return x if x else 1


def _swap_pairs(s):
    o = bytearray(s)
    for i in range(0, 32, 2):
        o[i], o[i + 1] = s[i + 1], s[i]
    return o


def enc_prefix(data):
    """Port of enc's straight-line prefix: 32 input bytes -> 32 bytes (state289)."""
    if len(data) != 32:
        raise ValueError("enc_prefix expects exactly 32 bytes")
    s = bytearray(data)
    s[0], s[31] = s[31], s[0]                                   # 0. init swap
    for i in range(32):
        s[i] = _nz(s[i] ^ K1[i])                               # 1. xor K1
    for i in range(32):
        s[i] = _nz(s[i] ^ K2[i])                               # 2. xor K2
    s = bytearray(_nz(S1.get(x, x)) for x in s)                # 3. SBOX S1
    s = bytearray(_nz(s[i] ^ (s[i - 1] if i else 0))           # 4. xor chain
                  for i in range(32))
    s = bytearray(_nz((s[i] + (s[i - 1] if i else 0)) & 0xFF)  # 5. add chain
                  for i in range(32))
    s = _swap_pairs(s)                                          # 6. permutation
    s = bytearray(_nz(S2.get(x, x)) for x in s)                # 7. SBOX S2
    for i in range(32):
        s[i] = _nz(s[i] ^ 0xFF)                                # 8. NOT
    for i in range(32):
        s[i] = _nz((s[i] + FIB[i]) & 0xFF)                     # 9. add Fibonacci
    return bytes(s)


def _selftest():
    with open(os.path.join(_HERE, "prefix_vectors.json")) as fh:
        vecs = json.load(fh)
    ok = 0
    for v in vecs:
        got = enc_prefix(bytes.fromhex(v["in"]))
        if got.hex() == v["state289"]:
            ok += 1
        else:
            print(f"  MISMATCH in={v['in']}\n    exp={v['state289']}\n    got={got.hex()}")
    print(f"enc_prefix self-test: {ok}/{len(vecs)} byte-exact vs captured oracle states")
    return ok == len(vecs)


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)
