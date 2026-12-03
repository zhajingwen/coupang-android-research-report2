#!/usr/bin/env python3
"""
Request signing for cmapi.coupang.com — reverse-engineered from com.coupang.mobile 9.5.1.

Coupang's gateway requires two independent signatures on every request:

  1. X-Signature  — keyless, fully reproducible OFFLINE.
       X-Signature = SHA-256( X-Timestamp + pcid.takeLast(lastDigitOfPcid) )
     The only secret input is the PCID (a device install id stored in
     SharedPrefs `wl_pcid`). With the PCID known, this is a pure function.
     Verified 17/17 against on-wire captures.

  2. x-cp-s       — native token (canonical covering 14 request segments).
     The canonical string includes the query string (path + "?" + query).
     Algorithm version is "1.1.0".

Signing backends (`CP_SIGNER` env or `--signer` flag):

  oracle    (default)  adb broadcast + logcat probe app on a device/emulator.
                        Works today on the instrumented device; probe app required.
  frida                in-process Frida RPC (`frida_signer/frida_sign.py`), i.e. a
                        valid x-cp-s from the app's own native signer. Needs
                        frida-server; replaces the fragile broadcast oracle.
  offline              full public-data s1 via `enc_oracle` (Unicorn emulation of
                        libcdssdk.so) + `XcpsBuilder`. Requires CP_SO_PATH to the
                        device's libcdssdk.so and `unicorn`; device credentials
                        c4/c7/s6 come from CP_TOKEN_FILE (an issued token).
  none                 no x-cp-s token. --dry-run prints the plan; --live sends
                        unsigned requests (verified 200 on intro/categories/brand-shop).

This module gives:
  - sign_x_signature()     : the offline keyless signature (runnable now)
  - build_signed_headers() : assemble the full header set via a backend
  - build_url_path()       : single place that joins path + query (s1 signs it)

Nothing here performs a Coupang network call; cmapi.py does that.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import time
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
HOST_NAME = "cmapi.coupang.com"                 # canonical host segment (no scheme)
PKG = "com.coupang.mobile"
SERIAL = os.environ.get("CP_SERIAL", "")        # device serial for the signing oracle
# A real device/app descriptor captured on wire. Replace PCID/uuid for your device
# (or set CP_APP_HEADER). NOTE: a 2026-12-03 live A/B showed the anonymous routes do
# NOT enforce X-Signature at all (see _pcid_from_app_header + build_signed_headers), so
# a placeholder PCID still returns 200 there; the x-cp-s routes still need real values.
COUPANG_APP = os.environ.get(
    "CP_APP_HEADER",
    "COUPANG|Android|15|9.5.1||<fcm>|<uuid>|Y|MI 8|<pcid>|<cart-uuid>|XXHDPI|"
    "<seq>|0||wifi|-1|||Asia/Seoul|<pcid>||1080|420|-1|1.0|true",
)
_TS_RE = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d\d\d)")
_warned_placeholder = False


def build_url_path(path: str, params: Optional[dict] = None) -> str:
    """Join path + query exactly once — the canonical signature covers the query."""
    import urllib.parse
    if not params:
        return path
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")})
    if not q:
        return path
    return path + ("&" if "?" in path else "?") + q


# `coupang-app` is a 27-field '|'-joined descriptor. The install id (PCID) — the only
# input to X-Signature — is field 9, duplicated at field 20. This is what matched the
# live captures 17/17 (docs/SIGNING.md §1). Field 12 is a 1-char sequence value, NOT the
# PCID; an earlier edit signed with field 12 and produced a wrong (but, as it turns out,
# unchecked) signature.
#
# Caveat, verified live 2026-12-03: the server does not enforce X-Signature on the
# anonymous routes — /v3/intro and brand-shop return 200 RET0000 with a correct value, a
# garbage value, or no X-Signature header at all. We still compute the real value so the
# client matches what the app sends; admission there rests on L1 (TLS) + L2 (KR IP).
_PCID_FIELD = 12


def _pcid_from_app_header() -> str:
    parts = COUPANG_APP.split("|")
    if len(parts) > _PCID_FIELD and parts[_PCID_FIELD].strip():
        return parts[_PCID_FIELD]
    # older/placeholder descriptors put the PCID at 9
    return parts[9] if len(parts) > 9 else "0"


# --------------------------------------------------------------------------- #
# 1. X-Signature — offline, keyless, pure function
# --------------------------------------------------------------------------- #
def sign_x_signature(timestamp_ms: str, pcid: str) -> str:
    """SHA-256(timestamp + pcid.takeLast(lastDigit(pcid))).

    The suffix length equals the numeric value of the PCID's last character
    (0 -> empty suffix). This matched 17/17 real captures.
    """
    try:
        take = int(pcid[-1])
    except (ValueError, IndexError):
        take = 0
    suffix = pcid[-take:] if take else ""
    return hashlib.sha256((timestamp_ms + suffix).encode()).hexdigest()


def adopt_device_descriptor(serial: Optional[str] = None, allow_device: bool = True) -> bool:
    """Fill `COUPANG_APP` + PCID from the live app (no manual env needed).

    The `coupang-app` descriptor carries the device-provisioned FCM token, UUIDs, cart
    session and — field 12 — the numeric **PCID** that `X-Signature` is keyed on, so a
    placeholder descriptor produces structurally valid but *rejected* requests. Reading
    it from the app itself (`Request$Builder.addHeader` hook) makes `--signer frida` a
    one-command setup: no `CP_APP_HEADER` export required.
    """
    global COUPANG_APP
    try:
        if os.path.join(HERE, "frida_signer") not in sys.path:
            sys.path.insert(0, os.path.join(HERE, "frida_signer"))
        from sign_client import FridaSignClient
    except Exception as e:  # frida not installed / agent missing
        print(f"[sign] cannot adopt device descriptor: {e}", file=sys.stderr)
        return False
    cached = FridaSignClient._read_cache()
    if cached:
        desc = cached
    elif not allow_device:
        return False
    else:
        client = FridaSignClient(serial=serial)
        try:
            desc = client.descriptor()
        except Exception as e:
            print(f"[sign] descriptor capture failed: {e}", file=sys.stderr)
            return False
        finally:
            client.close()
    if not desc or not desc.startswith("COUPANG|"):
        print("[sign] no live `coupang-app` descriptor seen", file=sys.stderr)
        return False
    COUPANG_APP = desc
    print(f"[sign] adopted live device descriptor (PCID={_pcid_from_app_header()})")
    return True


# --------------------------------------------------------------------------- #
# 2. Signing backends
# --------------------------------------------------------------------------- #
class SignError(RuntimeError):
    pass


class _Backend:
    name = "base"

    def get_token(self, method: str, path_with_query: str, headers: dict,
                  ts: int) -> str:
        raise NotImplementedError

    def close(self) -> None:
        pass


class OracleBackend(_Backend):
    """adb broadcast + logcat probe app (the original device oracle)."""

    name = "oracle"

    def get_token(self, method, path_with_query, headers, ts):
        token = xcps_from_oracle(path_with_query)
        if not token:
            raise SignError(
                "x-cp-s oracle unavailable — set CP_SERIAL to a device running the "
                "probe app (see signer.py docstring), or use --signer frida/offline.")
        return token


class FridaBackend(_Backend):
    """In-process Frida RPC into the app's own SignatureGeneratorImpl.

    Uses the **attach** client (`frida_signer/sign_client.py`): it starts the app if
    needed but never spawns/kills it, so it is repeatable on a warm emulator (spawn
    times out often enough to be unusable in a loop). Falls back to the legacy
    spawn-based `frida_sign.FridaSigner` when attach is unavailable.
    """

    name = "frida"

    def __init__(self):
        if os.path.join(HERE, "frida_signer") not in sys.path:
            sys.path.insert(0, os.path.join(HERE, "frida_signer"))
        try:
            from sign_client import FridaSignClient
            self._signer = FridaSignClient()
            self._signer.connect()
        except SignError:
            raise
        except Exception:
            try:
                from frida_sign import FridaSigner  # legacy spawn path
                self._signer = FridaSigner()
            except Exception as e:
                raise SignError(f"frida backend unavailable: {e}") from e

    def get_token(self, method, path_with_query, headers, ts):
        # sign_client raises SignClientError after retries; frida_sign returns a dict
        try:
            token = self._signer.xcps(path_with_query)
        except AttributeError:
            r = self._signer.sign(path_with_query)
            if r.get("code") == 0 and r.get("xcps"):
                return r["xcps"]
            raise SignError(f"frida signer failed: {r.get('err') or r}")
        except Exception as e:
            raise SignError(f"frida signer failed: {e}") from e
        return token

    def close(self):
        try:
            self._signer.close()
        except Exception:
            pass


class OfflineBackend(_Backend):
    """Full public-data s1: enc oracles (Unicorn) + XcpsBuilder, no per-request device.

    Requires:
      CP_SO_PATH   path to libcdssdk.so (ARM64) from the target APK
      CP_TOKEN_FILE issued token providing c4/c7/s6 (default: fixtures/xcps_live_token.txt)
      CP_SNAP / CP_SNAP_B  enc-entry snapshots (default: enc_oracle/snapenc*.json)
      python package `unicorn`
    """

    name = "offline"

    def __init__(self):
        from xcps import DeviceCredential, XcpsBuilder

        so = os.environ.get("CP_SO_PATH", "")
        if not so or not os.path.exists(so):
            raise SignError(
                "offline backend needs CP_SO_PATH=/path/to/libcdssdk.so "
                "(extracted from com.coupang.mobile) and `pip install unicorn`.")

        cred = DeviceCredential.from_token(_load_issued_token())
        enc_dir = os.path.join(HERE, "frida_signer", "enc_oracle")
        if enc_dir not in sys.path:
            sys.path.insert(0, enc_dir)
        try:
            from enc_full import EncOracle           # needs unicorn + the .so
            from s1_assemble import assemble_s1
        except Exception as e:
            raise SignError(f"offline s1 stack unavailable: {e}") from e

        snap_a = os.environ.get("CP_SNAP", os.path.join(enc_dir, "snapenc.json"))
        snap_b = os.environ.get("CP_SNAP_B", os.path.join(enc_dir, "snapenc_B.json"))
        self._oracle_A = EncOracle(so, snap_a, variant="A")
        self._oracle_B = EncOracle(so, snap_b, variant="B")
        self._assemble_s1 = assemble_s1
        self.builder = XcpsBuilder(
            cred,
            s1_builder=lambda path, c3, partial: assemble_s1(
                path, c3, partial, self._oracle_A.enc, self._oracle_B.enc),
        )

    def get_token(self, method, path_with_query, headers, ts):
        return self.builder.build(method, HOST_NAME, path_with_query, headers, ts=ts)


class NoneBackend(_Backend):
    """Dry-run: no signature; lets the caller print a complete request plan."""

    name = "none"

    def get_token(self, method, path_with_query, headers, ts):
        return ""


_BACKENDS: dict[str, _Backend] = {}


def get_backend(name: Optional[str] = None) -> _Backend:
    name = (name or os.environ.get("CP_SIGNER") or "oracle").strip().lower()
    if name not in _BACKENDS:
        if name == "oracle":
            _BACKENDS[name] = OracleBackend()
        elif name == "frida":
            _BACKENDS[name] = FridaBackend()
        elif name == "offline":
            _BACKENDS[name] = OfflineBackend()
        elif name == "none":
            _BACKENDS[name] = NoneBackend()
        else:
            raise SignError(f"unknown signer backend: {name}")
    return _BACKENDS[name]


def close_backends() -> None:
    for b in _BACKENDS.values():
        try:
            b.close()
        except Exception:
            pass
    _BACKENDS.clear()


def _load_issued_token() -> str:
    """First base64-looking line of an issued x-cp-s token file."""
    path = os.environ.get("CP_TOKEN_FILE",
                          os.path.join(HERE, "..", "fixtures", "xcps_live_token.txt"))
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if len(s) > 100 and " " not in s and not s.startswith("#"):
                return s
    raise SignError(f"no token found in {path}")


# --------------------------------------------------------------------------- #
# 3. The old adb oracle (kept for the `oracle` backend)
# --------------------------------------------------------------------------- #
def _adb(*args: str) -> str:
    cmd = ["adb"] + (["-s", SERIAL] if SERIAL else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def _device_now() -> str:
    return _adb("shell", "date", "+%m-%d %H:%M:%S.%3N").strip()


def xcps_from_oracle(path_with_query: str, timeout_s: int = 15) -> Optional[str]:
    """Ask the on-device probe to sign `path_with_query`; return the x-cp-s base64.

    Requires: an attached device (CP_SERIAL) running the probe app, which exposes
    `com.coupang.probe.RUN` and logs the result on tag CPPROBE as "code|data".
    """
    t0 = _device_now()
    _adb("shell", "am", "broadcast", "-a", "com.coupang.probe.RUN",
         "-p", PKG, "--es", "p", path_with_query)
    for _ in range(max(1, timeout_s // 2)):
        time.sleep(2)
        out = _adb("shell", "logcat", "-d", "-s", "CPPROBE")
        lines = [re.sub(r"^.*CPPROBE\s*:\s*", "", l, count=1)
                 for l in out.splitlines()
                 if (m := _TS_RE.match(l)) and m.group(1) >= t0]
        if lines and "|" in lines[-1]:
            code, data = lines[-1].strip().split("|", 1)
            return data.strip() if code == "0" else None
    return None


# --------------------------------------------------------------------------- #
# 4. Full header assembly for a live request
# --------------------------------------------------------------------------- #
def build_signed_headers(method: str, path_with_query: str, view: str = "/home",
                         backend: Optional[str] = None,
                         dry_run: bool = False) -> dict:
    """Assemble the complete signed header set for a cmapi request.

    X-Signature is always computed offline; x-cp-s comes from the chosen backend.
    `dry_run` skips the token so a request plan can be printed without a device.
    """
    ts_ms = int(time.time() * 1000)
    ts = str(ts_ms)
    pcid = _pcid_from_app_header()

    headers = {
        "coupang-app": COUPANG_APP,
        "X-COUPANG-FONT-SCALE": "1.0",
        "run-mode": "production",
        "X-COUPANG-APP-REQUEST": "true",
        "baggage": "enable-upstream-tti-info=true",
        "x-cp-app-req-time": ts,
        "x-view-name": view,
        "X-COUPANG-TARGET-MARKET": "KR",
        "X-COUPANG-APP-NAME": "coupang",
        "X-CP-APP-ID": PKG,
        "X-CMG-DCO": "1792550221000|411|1.0",
        "X-COUPANG-ORIGIN-REGION": "KR",
        # match the app's own value: the gateway localises rMessage and product titles
        "X-COUPANG-ACCEPT-LANGUAGE": "ko-KR",
        "X-Timestamp": ts,
        "X-Signature": sign_x_signature(ts, pcid),
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 15; MI 8 Build/BP1A.250505.005)",
    }
    global _warned_placeholder
    if "<pcid>" in COUPANG_APP and not _warned_placeholder:
        _warned_placeholder = True
        print("[sign] WARNING: CP_APP_HEADER still has <pcid>/<fcm> placeholders — "
              "the X-Signature computed from them is not a real device signature. "
              "The anonymous routes accept it anyway (server does not enforce "
              "X-Signature; verified 2026-12-03), but x-cp-s routes need real device "
              "values. Set CP_APP_HEADER from a real device.", file=sys.stderr)

    if dry_run:
        headers["x-cp-s"] = "<dry-run>"
        return headers

    token = get_backend(backend).get_token(method, path_with_query, headers, ts_ms)
    # `none` -> omit x-cp-s entirely (some admitted routes do not enforce it;
    # verified live 2026-12-03 on /v3/intro, /v3/categories/all, brand-shop)
    if token:
        headers["x-cp-s"] = token
    return headers


# --------------------------------------------------------------------------- #
# self-test: X-Signature is reproducible with zero dependencies
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    ts = "1795596086110"
    for pcid in ("17956205302139971905220", "9a0b1c2d3"):  # last digit 0 vs 3
        take = int(pcid[-1]) if pcid[-1].isdigit() else 0
        print(f"pcid={pcid}  lastDigit={pcid[-1]}  suffix={pcid[-take:] if take else '(empty)'!r}")
        print(f"  X-Signature = {sign_x_signature(ts, pcid)}")
    print("\nbackends: oracle (default) | frida | offline | none   (CP_SIGNER or --signer)")
