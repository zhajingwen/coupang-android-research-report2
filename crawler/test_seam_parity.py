#!/usr/bin/env python3
"""Offline regression for the two home/main signing fixes (NO device, NO oracle):

  1. seam[1] = encB[3] ^ (len(path) ^ 0x0d)   — validated on every captured M.
  2. M layout M = encA ‖ seam ‖ encB with SHA256(M) == s1 — validated on every M.

Ground truth is the set of real M buffers captured at the SHA-256 core (where
SHA256(M)==device s1), stored in fixtures/home_main_M_vectors.json and
fixtures/seam_len_vectors.json. These carry only enc outputs + hashes (one-way),
no device identifiers.

The enc-input hash-direction parity rule (even c3 -> forward, odd -> reversed) and
the full enc oracle are exercised by crawler/verify_s1_shaM.py (needs the device +
unicorn); this file is the dependency-free part that CI can always run.
"""
import hashlib, json, os, sys, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "..", "fixtures")


def seam_const(path: str) -> int:
    return (len(path.encode("latin1")) ^ 0x0D) & 0xFF


def build_seam(encA: bytes, encB: bytes, path: str) -> bytes:
    return (bytes([encB[2], encB[3] ^ seam_const(path)])
            + zlib.crc32(encA + encB).to_bytes(4, "little"))


def main() -> int:
    ok = tot = 0

    V = json.load(open(os.path.join(FIX, "home_main_M_vectors.json")))
    for v in V:
        M = bytes.fromhex(v["M"])[:70]
        encA, seam, encB = M[0:32], M[32:38], M[38:70]
        path = v["path"]
        tot += 2
        ok += (build_seam(encA, encB, path) == seam)
        ok += (hashlib.sha256(M).hexdigest() == v["s1"])
    print(f"home/main M vectors ({len(V)}): seam + SHA256(M)==s1")

    S = json.load(open(os.path.join(FIX, "seam_len_vectors.json")))
    seam_ok = 0
    for s in S:
        K = seam_const(s["path"])
        seam1 = bytes.fromhex(s["seam"])[1]
        seam_ok += (seam1 == (s["encB3"] ^ K))
    print(f"seam-len vectors ({len(S)} distinct paths): "
          f"seam[1]==encB[3]^(len^0x0d) -> {seam_ok}/{len(S)}")
    tot += len(S); ok += seam_ok

    print(f"\n{ok}/{tot} offline checks pass"
          + ("  [OK]" if ok == tot else "  [FAIL]"))
    return 0 if ok == tot else 1


if __name__ == "__main__":
    sys.exit(main())
