#!/usr/bin/env python3
"""
s1_assemble.py - the COMPLETE structure of the x-cp-s `s1` token, in pure Python.

`s1 = SHA256(M)`, and M (the 70-byte buffer the native code hashes) is now fully
mapped:

    M = enc(A)[32]  ‖  seam[6]  ‖  enc(B)[32]

    seam = bytes([ enc(B)[2], enc(B)[3] ^ 0x07 ])  +  crc32_le( enc(A) ‖ enc(B) )

where
    A = enc_input_A(path, c3)      # pure Python  (see enc_input.py)   ✅
    B = enc_input_B(partial)       # pure Python  (see enc_input.py)   ✅
    enc(...) = the in-place byte cipher in libcdssdk.so                ⬅ only
                                                                          unported
                                                                          piece

Everything except `enc` itself is reproduced here with no device:
  * both enc INPUTS A and B (enc_input.py, verified byte-exact);
  * the 6-byte seam — recovered from real M buffers captured at the final SHA-256
    input (sha256 core @ +0x165e78) and verified byte-exact: seam[0]=enc(B)[2],
    seam[1]=enc(B)[3]^0x07, seam[2:6]=little-endian CRC-32 of enc(A)‖enc(B).
    (The earlier seam[1]=enc(B)[2]^7 guess was a coincidence of one vector where
    enc(B)[2]==enc(B)[3]; distinguishing vectors below pin it to enc(B)[3].)
  * the final SHA-256.

So `s1` is fully determined by **public request data + the `enc` transform**:
there is no device key and no device-side randomness in the chain. The one
remaining computational blocker for a 100%-offline s1 is porting `enc`'s
data-dependent tail (its 10-round straight-line prefix is already ported in
enc_prefix.py; the ~2400-write tail is characterised in ROUNDS.md).

`assemble_s1` takes `enc` as a callback so it works TODAY with the device oracle
(cp_lib.Signer().enc) and will work unchanged with a pure-Python `enc` once that
is ported. Note A and B are produced by two different native enc *variants*
(dispatch arg w2=3 for A, w2=7 for B), so a full port needs both.
"""
import hashlib
import os
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enc_input import enc_input_A, enc_input_B  # noqa: E402


def _crc32_le(data: bytes) -> bytes:
    return zlib.crc32(data).to_bytes(4, "little")


def build_seam(encA_out: bytes, encB_out: bytes) -> bytes:
    """The 6-byte seam M[32:38], purely from the two enc outputs.

    Legacy rule recovered from the 38 `signData` M-captures (see TAIL-ANALYSIS Round 10):
    `seam = [encB[2], encB[3]^0x07] ‖ crc32_le(encA‖encB)`. Kept for those vectors.
    """
    return bytes([encB_out[2], encB_out[3] ^ 0x07]) + _crc32_le(encA_out + encB_out)


def build_seam_v2(encA_out: bytes, encB_out: bytes) -> bytes:
    """Seam rule re-fitted on 10 live `DeviceSecuritySdk.s` signings (2026-12-03).

    With M captured at the SHA-256 core (`libcdssdk.so+0x165e78`, len=70) during
    in-process `DeviceSecuritySdk.s(...)` calls, and with encB[2]&3 covering all four
    residues, the byte-exact rule was:

        seam[0]   = encB[2] ^ 0x02      (10/10; "encB[2]-2" only 7/10 — disproved)
        seam[1]   = encB[3] ^ 0x37      (10/10; the legacy ^0x07 gave 0/10)
        seam[2:6] = crc32_le(encA ‖ encB)   (10/10)

    `SHA256(encA ‖ seam ‖ encB) == s1` held on every capture, so the M layout is
    unchanged — only these two bytes differ from the legacy rule. Which rule the
    server ever checks is unobservable: it accepts tokens minted for a *different*
    path (see docs/HOME-MAIN.md §2), so `s1` is not request-bound server-side.
    """
    return bytes([encB_out[2] ^ 0x02, encB_out[3] ^ 0x37]) + _crc32_le(encA_out + encB_out)


def assemble_M(encA_out: bytes, encB_out: bytes) -> bytes:
    """The 70-byte buffer M = enc(A) ‖ seam ‖ enc(B)."""
    if len(encA_out) != 32 or len(encB_out) != 32:
        raise ValueError("enc outputs must be 32 bytes each")
    return encA_out + build_seam(encA_out, encB_out) + encB_out


def assemble_s1(path: str, c3, partial: str, enc_A, enc_B) -> bytes:
    """Full s1 from public request data.

    enc_A, enc_B : callables  bytes(32) -> bytes(32)  applying the native `enc`
                   to inputs A and B respectively (device oracle today; a
                   pure-Python port later). They are separate because A and B use
                   different native enc variants.
    """
    a = enc_A(enc_input_A(path, c3))
    b = enc_B(enc_input_B(partial))
    return hashlib.sha256(assemble_M(a, b)).digest()


# --------------------------------------------------------------- self-test
# Captured live: enc OUTPUTS (device) + the resulting s1. enc outputs are
# low-entropy transform results and the hash is one-way: no device identifiers.
_VECTORS = [
    # (encA_out, encB_out, expected s1) — real M buffers captured at the SHA-256
    # input. All have enc(B)[2] != enc(B)[3], so they distinguish seam[1]=enc(B)[3]^7
    # from the old enc(B)[2]^7 guess.
    ("787878787878060606065b5b5b5b5b5b5b787878060606060606060606060606",
     "5c51515c5c5c5c5c5c5c5c747474060606060606067406060606060674747474",
     "08694afe2a3378e2618dd285f185dc3133fd8f56c42f622c005f06c492e20539"),
    ("0606060606060606060673737474747473737474060606060606060606060606",
     "62626206064f4f62626262620606060606060606065f060606065e5f5f5f5f5f",
     "fcffd71ffe60066867c4f95732b04311e116c159ba6a10aa6b2d96536ad61a62"),
    ("06060606067e7e7f7f7f7f7f06060606067f7f06060606686806060606060606",
     "5b5b5b0606064c4c4c5b5b5b5b06060606065b5b5b5b5b5b0608060606060808",
     "5e9c9f4c5da9e832e0c26b49c4b6d3da020c0cbd676f186290a05d866be77c4a"),
]


def _selftest() -> bool:
    ok = 0
    for a_hex, b_hex, exp in _VECTORS:
        a, b = bytes.fromhex(a_hex), bytes.fromhex(b_hex)
        got = hashlib.sha256(assemble_M(a, b)).hexdigest()
        if got == exp:
            ok += 1
        else:
            print(f"  MISMATCH\n    M   ={assemble_M(a,b).hex()}\n    exp ={exp}\n    got ={got}")
    print(f"s1_assemble self-test: {ok}/{len(_VECTORS)} "
          f"(seam + CRC32 + SHA256 reconstruct s1 from enc outputs)")
    return ok == len(_VECTORS)


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)
