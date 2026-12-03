#!/usr/bin/env python3
"""
x-cp-s token — reverse-engineered structure + pure-Python reference builder.

x-cp-s is a base64 of an ``&``-joined key/value map with fields c1..c9 and s1..s6.
This module reproduces every DETERMINISTIC field in pure Python (verified field-by-
field against a live token captured from the app's own signer), and isolates the
keyless-but-native s1 core behind a single pluggable seam.

Field taxonomy (confirmed against a live token, see validate_against()):

  reproducible in pure Python (no secret needed):
    c1 = "1"                      protocol tag
    c2 = "1.0.1"                  sub-version
    c3 = <epoch ms>               request time
    c5 = "com.coupang.mobile"     package
    c6 = <app version>            e.g. "9.5.1"
    c8 = Long.toString(c3, 32)    base-32 of the timestamp   [VERIFIED]
    c9 = <monotonic counter>      +1 per signing (anti-replay)
    s2 = "1.1.0"                  algorithm version
    s3 = LE(CRC32(path)) ‖ nonce  path MUST include query     [VERIFIED]

  device-provisioned (issued by the server once; echoed, not secret-to-signing):
    c4 = 123 B   server-issued device ciphertext (provisioning credential)
    c7 = 91 B    device EC P-256 public key (SPKI DER)
    s6 = 65 B    EC point (provisioned; echoed per request, not recomputed)

  s1 = 32 B — KEYLESS SHA-256 cascade over PUBLIC request data (see s1_cascade.py):
    live native instrumentation DISPROVED the earlier "AES-GCM over ECDH(keystore)"
    guess. s1 = SHA256(serialize(H0, H1)) where
      H0 = SHA256(canonical[::-1])     H1 = SHA256(partial_token c1..c8 [::-1])
    No AndroidKeyStore key, no ECDH, no AES-GCM, no device secret. Verified byte-exact
    against 14 live signings. Stages H0/H1 are pure Python; the final 70-byte
    `serialize()` is a keyless obfuscated encoder still resident in native code.

Because s1 is keyless, the only per-device material is c4/c7/s6 (provisioned, and NOT
needed to compute s1). `XcpsBuilder` takes a `s1_signer(canonical) -> bytes` callback:
today the in-process native signer (Frida RPC) or, once `serialize()` is ported, a
fully pure-Python s1 (see s1_cascade.py).

CANONICAL (what s1 signs) — 14 segments joined by '|', empty -> '-':
  method|host|path(+query)|coupang-app|x-coupang-font-scale|x-coupang-app-request
        |x-cp-app-req-time|x-coupang-target-market|x-coupang-app-name|x-cp-app-id
        |x-cmg-dco|x-coupang-origin-region|x-coupang-accept-language|authorization
"""
from __future__ import annotations

import base64
import os
import time
import zlib
from typing import Callable, Optional

CANONICAL_HEADERS = [
    "coupang-app", "x-coupang-font-scale", "x-coupang-app-request",
    "x-cp-app-req-time", "x-coupang-target-market", "x-coupang-app-name",
    "x-cp-app-id", "x-cmg-dco", "x-coupang-origin-region",
    "x-coupang-accept-language", "authorization",
]


# --------------------------------------------------------------------------- #
# deterministic primitives (pure Python, verified against a live token)
# --------------------------------------------------------------------------- #
def base32_timestamp(epoch_ms: int) -> str:
    """c8 = Java Long.toString(c3, 32): base-32 with digits 0-9a-v. [VERIFIED]"""
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    n, out = epoch_ms, ""
    if n == 0:
        return "0"
    while n:
        out = digits[n % 32] + out
        n //= 32
    return out


def s3_bytes(path_with_query: str, nonce4: Optional[bytes] = None) -> bytes:
    """s3 = little-endian CRC32(path) ‖ 4-byte nonce. path MUST include query. [VERIFIED]"""
    crc = zlib.crc32(path_with_query.encode()) & 0xFFFFFFFF
    nonce4 = nonce4 if nonce4 is not None else os.urandom(4)
    return crc.to_bytes(4, "little") + nonce4


def canonical_string(method: str, host: str, path_with_query: str, headers: dict) -> str:
    """Build the 14-segment canonical that s1 authenticates."""
    segs = [method, host, path_with_query]
    for h in CANONICAL_HEADERS:
        v = headers.get(h) or headers.get(h.title()) or headers.get(h.upper())
        segs.append(v if v else "-")
    return "|".join(segs)


# --------------------------------------------------------------------------- #
# the device-provisioned material + the (keyless) native s1 seam
# --------------------------------------------------------------------------- #
class DeviceCredential:
    """The server-provisioned parts of x-cp-s (c4/c7/s6; opaque, per-device).
    Not used to compute s1 — s1 is keyless (see s1_cascade.py)."""

    def __init__(self, c4_b64: str, c7_b64: str, s6_b64: str):
        self.c4 = c4_b64   # 123 B server-issued ciphertext
        self.c7 = c7_b64   # 91 B device EC P-256 public key (SPKI)
        self.s6 = s6_b64   # 65 B EC point

    @classmethod
    def from_token(cls, token_b64: str) -> "DeviceCredential":
        f = decode_token(token_b64)
        return cls(f["c4"], f["c7"], f["s6"])


# s1_signer: canonical string -> 32-byte s1. The ONLY step that needs the device.
S1Signer = Callable[[str], bytes]
# s1_builder: (path, c3, partial c1..c8) -> 32-byte s1. The full public-data form
# used by s1_assemble.assemble_s1 (enc oracles today, pure Python port later).
S1FromPartial = Callable[[str, int, str], bytes]


class XcpsBuilder:
    """Assemble a complete x-cp-s token in pure Python, given a device credential
    and one s1 source — either a canonical-only signer (device/native) or the
    full public-data builder (`s1_builder(path, c3, partial)`)."""

    def __init__(self, credential: DeviceCredential,
                 s1_signer: Optional[S1Signer] = None,
                 package: str = "com.coupang.mobile", app_version: str = "9.5.1",
                 s1_builder: Optional[S1FromPartial] = None):
        if s1_signer is None and s1_builder is None:
            raise ValueError("XcpsBuilder needs s1_signer or s1_builder")
        self.cred = credential
        self.s1_signer = s1_signer
        self.s1_builder = s1_builder
        self.pkg = package
        self.ver = app_version
        self._counter = 0

    def build(self, method: str, host: str, path_with_query: str, headers: dict,
              ts: Optional[int] = None) -> str:
        ts = int(ts if ts is not None else time.time() * 1000)
        self._counter += 1
        # c1..c8 are the "partial token" the native code hashes as H1 (SIGNING.md §2b)
        fields = {
            "c1": "1",
            "c2": "1.0.1",
            "c3": str(ts),
            "c4": self.cred.c4,
            "c5": self.pkg,
            "c6": self.ver,
            "c7": self.cred.c7,
            "c8": base32_timestamp(ts),
        }
        if self.s1_builder is not None:
            partial = "&".join(f"{k}={v}" for k, v in fields.items())
            s1 = self.s1_builder(path_with_query, ts, partial)
        else:
            canonical = canonical_string(method, host, path_with_query, headers)
            s1 = self.s1_signer(canonical)                  # <-- keyless native core
        fields.update({
            "c9": str(self._counter),
            "s1": base64.b64encode(s1).decode(),
            "s2": "1.1.0",
            "s3": base64.b64encode(s3_bytes(path_with_query)).decode(),
            "s6": self.cred.s6,
        })
        plain = "&".join(f"{k}={v}" for k, v in fields.items())
        return base64.b64encode(plain.encode()).decode()


# --------------------------------------------------------------------------- #
# decode + validation against a live token
# --------------------------------------------------------------------------- #
def decode_token(token_b64: str) -> dict:
    plain = base64.b64decode(token_b64).decode("latin1")
    return dict(kv.split("=", 1) for kv in plain.split("&") if "=" in kv)


def validate_against(token_b64: str, path_with_query: str) -> dict:
    """Prove the deterministic reverse-engineering: recompute c8 and s3's CRC prefix
    from the token's own c3/path and check they match the token. Returns a report."""
    f = decode_token(token_b64)
    c3 = int(f["c3"])
    c8_calc = base32_timestamp(c3)
    s3 = base64.b64decode(f["s3"])
    crc_calc = (zlib.crc32(path_with_query.encode()) & 0xFFFFFFFF).to_bytes(4, "little")
    report = {
        "c8": {"token": f["c8"], "computed": c8_calc, "ok": f["c8"] == c8_calc},
        "s3_crc": {"token": s3[:4].hex(), "computed": crc_calc.hex(), "ok": s3[:4] == crc_calc},
        "device_bound_present": {k: (k in f) for k in ("c4", "c7", "s1", "s6")},
    }
    return report


def _load_fixture() -> tuple[str, str]:
    """Load the captured live token + the path it signed from fixtures/."""
    here = os.path.dirname(os.path.abspath(__file__))
    fp = os.path.join(here, "..", "fixtures", "xcps_live_token.txt")
    tok, path = "", "/modular/v1/pages/32/home/main?apiCall=true"
    with open(fp, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("signed_path="):
                path = line.split("=", 1)[1]
            elif line:
                tok = line
    return tok, path


if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) > 2:
        tok, path = sys.argv[1], sys.argv[2]
    else:
        tok, path = _load_fixture()   # real token captured from the app's own signer
    print("validating deterministic x-cp-s fields against a live token:\n")
    report = validate_against(tok, path)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    ok = report["c8"]["ok"] and report["s3_crc"]["ok"]
    print("\nRESULT:", "PASS — deterministic fields reproduced in pure Python"
          if ok else "FAIL")
    sys.exit(0 if ok else 1)
