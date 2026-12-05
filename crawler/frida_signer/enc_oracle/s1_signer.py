#!/usr/bin/env python3
"""
s1_signer.py — the single black-box entry point for Coupang x-cp-s `s1`.

Device-FREE: no live phone per call. It runs the native `enc` cipher under a
Unicorn snapshot (enc_full.EncOracle), so its only inputs are PUBLIC request data:

    s1 = OfflineS1(SO).s1(path, c3, partial)      # -> 32 raw bytes

where
    path    : request path WITH query, exactly as signed  (e.g. "/v3/ablist")
    c3      : token field c3, the request time in epoch-ms (int or str)
    partial : the c1..c8 partial-token string, exactly as the app hashes it
              (the 370-byte SHA-256 input; emitted across token fields c1..c8)

Pipeline (every step verified byte-exact against the device — see Round 1-10 in
TAIL-ANALYSIS.md):
    A_in = enc_input_A(path, c3)            # pure Python
    B_in = enc_input_B(partial)             # pure Python
    encA = enc(A_in)  [variant A]           # device-free Unicorn oracle
    encB = enc(B_in)  [variant B]           # device-free Unicorn oracle
    M    = encA || [encB[2], encB[3]^7] || crc32_le(encA||encB) || encB
    s1   = SHA256(M)

Dependencies (NOT pure-python / NOT dependency-free): the `unicorn` package, this
folder's snapshot files (snapenc.json, snapenc_B.json, dataseg.json) and the app's
libcdssdk.so. "Device-free" means no phone at request time; it does not mean no deps.

The two enc oracles are built ONCE in the constructor and reused, so per-call cost
is just two Unicorn runs. Construct one OfflineS1 and keep it.

CLI:  python3 s1_signer.py <libcdssdk.so> <path> <c3> <partial>
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from enc_input import enc_input_A, enc_input_B, variant_for_c3   # noqa: E402
from enc_full import EncOracle                    # noqa: E402
from s1_assemble import assemble_M                 # noqa: E402
import hashlib                                     # noqa: E402

# Default location of the app's native lib. The lib ships INSIDE the repo
# (vendored from com.coupang.mobile 9.5.1's split_config.arm64_v8a.apk) so the
# offline signer runs anywhere with no device/APK fetch. Override with the CP_SO
# env var or the ctor arg to point at a different build.
_BUNDLED_SO = os.path.join(_HERE, "libs_all", "lib", "arm64-v8a", "libcdssdk.so")
DEFAULT_SO = os.environ.get("CP_SO") or _BUNDLED_SO


class OfflineS1:
    """Device-free s1 signer. Build once, call .s1(path, c3, partial) per request."""

    def __init__(self, so: str | None = None, snap_dir: str | None = None,
                 variant_A: str = "reversed"):
        so = so or DEFAULT_SO
        snap_dir = snap_dir or _HERE
        self.so = so
        self.variant_A = variant_A
        self._oracle_A = EncOracle(so, os.path.join(snap_dir, "snapenc.json"), variant="A")
        self._oracle_B = EncOracle(so, os.path.join(snap_dir, "snapenc_B.json"), variant="B")

    def enc_A(self, a_in: bytes):
        """enc variant A (device-free). Returns 32 bytes, or None if emulation stalled."""
        return self._oracle_A.enc(a_in)

    def enc_B(self, b_in: bytes):
        """enc variant B (device-free). Returns 32 bytes, or None if emulation stalled."""
        return self._oracle_B.enc(b_in)

    def s1(self, path: str, c3, partial: str, variant: str | None = None) -> bytes:
        """Return the 32-byte s1 for this request (raw bytes; b64 it for token field s1).

        The enc-input hash direction is gated by c3 parity (EVEN c3 -> forward,
        ODD c3 -> reversed) and applies to BOTH A and B. Pass `variant` only to
        override. Since a device-free signer owns c3, prefer choosing an odd/even
        c3 and letting this pick the matching direction. seam[1] folds in the path
        length (len(path) ^ 0x0d), so `path` must be exactly the signed string.
        """
        v = variant or variant_for_c3(c3)
        a_in = enc_input_A(path, c3, variant=v)
        b_in = enc_input_B(partial, variant=v)
        enc_a = self._oracle_A.enc(a_in)
        enc_b = self._oracle_B.enc(b_in)
        if enc_a is None or enc_b is None:
            raise RuntimeError("enc oracle returned None (emulation did not finalize)")
        return hashlib.sha256(assemble_M(enc_a, enc_b, path)).digest()


if __name__ == "__main__":
    import base64
    if len(sys.argv) < 5:
        print("usage: python3 s1_signer.py <libcdssdk.so> <path> <c3> <partial>")
        sys.exit(2)
    so, path, c3, partial = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    signer = OfflineS1(so)
    out = signer.s1(path, c3, partial)
    print("s1 (hex)   :", out.hex())
    print("s1 (base64):", base64.b64encode(out).decode())
