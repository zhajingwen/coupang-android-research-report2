#!/usr/bin/env python3
"""
Host-side x-cp-s signer driven by Frida RPC — replaces the am-broadcast/logcat oracle.

This connects to the Coupang app running on an instrumented emulator and calls the
app's REAL signer (`SignatureGeneratorImpl.signData`) in-process, returning a valid
x-cp-s for any path — programmatically, with no broadcast and no logcat scraping.

Why this exists (see ../../docs/SIGNING.md): the s1 field is computed by libcdssdk's
*native, statically-linked* crypto (confirmed by instrumentation: the signing path
invokes neither Java JCA nor libcrypto's exported ECDH/AES-GCM). Reproducing s1 in
pure Python therefore requires lifting that native crypto — a separate effort. Until
then, this RPC is the clean "s1 source": the irreducible native core runs on the
device, everything around it (canonical, field packing, validation) is pure Python
in ../xcps.py.

Breakthrough enabling this (frida 17 removed the built-in Java bridge):
    the agent is built with `frida-compile` bundling `frida-java-bridge`, so Java.use
    works on frida 17. The prebuilt agent.compiled.js is checked in — no npm needed.

Requirements: an emulator with the app installed + frida-server running; host `frida`.
Rebuild the agent (optional): `frida-compile agent.js -o agent.compiled.js`.

Usage:
    python3 frida_sign.py /v3/intro
    python3 frida_sign.py "/modular/v1/pages/11/products/brand-shop?brandName=%EB%82%98%EC%9D%B4%ED%82%A4"
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")
PKG = "com.coupang.mobile"
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.join(HERE, "agent.compiled.js")


def _adb(*a: str) -> str:
    return subprocess.run(["adb", "-s", SERIAL, "shell"] + list(a),
                          capture_output=True, text=True).stdout


class FridaSigner:
    """Spawns the app under Frida and exposes sign(path) -> x-cp-s."""

    def __init__(self, warmup_s: int = 8):
        import frida  # imported lazily so pure-Python modules don't need it
        self._frida = frida
        self.dev = frida.get_device(SERIAL)
        _adb("am", "force-stop", PKG)
        time.sleep(1)
        self.pid = self.dev.spawn([PKG])
        self.session = self.dev.attach(self.pid)
        with open(AGENT, encoding="utf-8") as f:
            self.script = self.session.create_script(f.read())
        self.script.on("message", lambda m, d: None)
        self.script.load()
        self.dev.resume(self.pid)
        time.sleep(warmup_s)  # let the signature SDK + native lib initialize

    def sign(self, path_with_query: str, retries: int = 3) -> dict:
        """Return {'code': 0, 'xcps': '<base64>'} from the real in-process signer.

        Retries a few times: right after spawn the app's classloader/native SDK may
        not be ready yet (Java.use can transiently fail), so we back off and retry.
        """
        last = {}
        for attempt in range(retries):
            try:
                r = self.script.exports_sync.sign(path_with_query)
                if r.get("code") == 0 and r.get("xcps"):
                    return r
                last = r
            except Exception as e:  # class not loaded yet, etc.
                last = {"err": str(e)}
            time.sleep(2)
        return last

    def close(self):
        try:
            self.session.detach()
        except Exception:
            pass


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "/v3/intro"
    signer = FridaSigner()
    try:
        r = signer.sign(path)
        print(f"path   : {path}")
        print(f"code   : {r.get('code')}  (0 = success)")
        xcps = r.get("xcps")
        if xcps:
            print(f"x-cp-s : {xcps[:72]}...  (len {len(xcps)})")
            # tie it back to the pure-Python layer: validate deterministic fields
            sys.path.insert(0, os.path.join(HERE, ".."))
            from xcps import validate_against  # noqa: E402
            rep = validate_against(xcps, path)
            print(f"verify : c8 {'OK' if rep['c8']['ok'] else 'FAIL'}, "
                  f"s3-CRC {'OK' if rep['s3_crc']['ok'] else 'FAIL'} "
                  f"(deterministic fields reproduced in pure Python)")
        else:
            print("error  :", r.get("err"))
    finally:
        signer.close()
