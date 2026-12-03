#!/usr/bin/env python3
"""
Attach-based Frida bridge to the Coupang app — the working `frida` signer backend.

Why this exists (2026-12-03): the original `frida_sign.py` **spawns** the app. On a warm
emulator `adb`-spawn with Frida frequently times out (`TimedOutError: unexpectedly timed
out while waiting for app to launch`), and the app is heavy enough that a spawn+attach
round trip costs ~15 s. This module instead:

  1. makes sure the app process is alive (`adb am start`, wait for `pidof`),
  2. **attaches** to it (no spawn, no kill), and
  3. loads `fetch_agent.compiled.js`, which exposes three RPCs:

       sign(pathWithQuery) -> {"code": 0, "xcps": "<base64 x-cp-s>"}
       captured()          -> {"app": "<coupang-app descriptor>", "xcps": ..., "n": N}
       fetch(url, headers) -> {"code": 200, "body": "<raw response>"}

`sign()` calls the app's real `SignatureGeneratorImpl.signData` (the native libcdssdk
chain) so `x-cp-s` is genuine. `captured()` reads the live `coupang-app` header and the
`x-cp-s` the app puts on the wire — captured at `okhttp3.Request$Builder.addHeader`, i.e.
*after* the app's interceptors (the pre-interceptor `RealCall.request()` view does NOT
contain `x-cp-s`, which is what made home/main look token-free earlier).

`fetch()` runs the GET through the app's own OkHttp/Conscrypt stack; it is the fallback
for anything the host-side transport cannot reach.

Usage
-----
    python3 sign_client.py /modular/v1/pages/32/home/main?apiCall=true
    python3 sign_client.py --captured          # live descriptor + token
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.join(HERE, "fetch_agent.compiled.js")
PKG = "com.coupang.mobile"
LAUNCHER = f"{PKG}/.activity.SplashActivity"


class SignClientError(RuntimeError):
    pass


def _adb(serial: str, *args: str) -> str:
    return subprocess.run(["adb", "-s", serial, "shell", *args],
                          capture_output=True, text=True).stdout


class FridaSignClient:
    """Attach to a running (or started) Coupang app and expose sign/captured/fetch."""

    def __init__(self, serial: Optional[str] = None, pkg: str = PKG,
                 agent: str = AGENT, boot_wait: float = 1.5):
        import frida  # lazy: only the frida backend needs it
        self._frida = frida
        self.serial = serial or os.environ.get("CP_SERIAL") or "emulator-5554"
        self.pkg = pkg
        self.agent = agent
        self.boot_wait = boot_wait
        self._session = None
        self._script = None
        self.pid = 0

    # -- lifecycle --------------------------------------------------------- #
    def _pid(self) -> Optional[int]:
        out = _adb(self.serial, "pidof", self.pkg).strip()
        if not out:
            return None
        try:
            return int(out.split()[0])
        except ValueError:
            return None

    def start_app(self, wait: float = 12.0) -> int:
        """Start the app if it is not running; return its pid."""
        pid = self._pid()
        if pid:
            return pid
        _adb(self.serial, "am", "start", "-n", LAUNCHER)
        deadline = time.time() + wait
        while time.time() < deadline:
            pid = self._pid()
            if pid:
                return pid
            time.sleep(0.4)
        raise SignClientError(
            f"{self.pkg} did not start on {self.serial} within {wait:.0f}s")

    def connect(self) -> "FridaSignClient":
        if self._script is not None:
            return self
        self.pid = self.start_app()
        # give the ART/Java world a beat before attaching (attaching mid-init can SIGSEGV)
        time.sleep(self.boot_wait)
        dev = self._frida.get_device(self.serial)
        self._session = dev.attach(self.pid)
        with open(self.agent, encoding="utf-8") as f:
            source = f.read()
        self._script = self._session.create_script(source)
        self._script.on("message", lambda m, d: None)
        self._script.load()
        return self

    def close(self) -> None:
        try:
            if self._script is not None:
                self._script.unload()
        except Exception:
            pass
        try:
            if self._session is not None:
                self._session.detach()
        except Exception:
            pass
        self._script = self._session = None

    # -- RPCs -------------------------------------------------------------- #
    def _rpc(self, name: str, *args, retries: int = 3):
        """Call an agent export, transparently re-attaching if the script died.

        Frida scripts die whenever the app process is restarted (low-memory kill,
        crash, or the user closing it). A crawler that runs for minutes must survive
        that, so a destroyed script/session triggers a fresh attach and one retry.
        """
        last: Optional[Exception] = None
        for attempt in range(retries):
            try:
                self.connect()
                return getattr(self._script.exports_sync, name)(*args)
            except Exception as e:  # noqa: BLE001 - any transport failure -> reconnect
                msg = f"{e}".lower()
                last = e
                if any(t in msg for t in ("destroyed", "detached", "not attached",
                                          "process not found", "invalid operation",
                                          "connection closed")):
                    self.close()
                    time.sleep(0.5 + attempt)
                    continue
                raise
        raise SignClientError(f"frida RPC {name} failed after {retries} attaches: {last}")

    def sign(self, path_with_query: str) -> dict:
        return self._rpc("sign", path_with_query)

    def xcps(self, path_with_query: str, retries: int = 3) -> str:
        last: dict = {}
        for _ in range(retries):
            r = self.sign(path_with_query)
            if r.get("code") == 0 and r.get("xcps"):
                return r["xcps"]
            last = r
            time.sleep(1.0)
        raise SignClientError(f"x-cp-s signing failed: {last.get('err') or last}")

    def captured(self) -> dict:
        return self._rpc("captured")

    CACHE = os.path.join(HERE, "..", ".cache", "device_descriptor.json")

    @staticmethod
    def _read_cache() -> Optional[str]:
        try:
            with open(FridaSignClient.CACHE, encoding="utf-8") as f:
                d = json.load(f)
            v = d.get("coupang_app")
            return v if isinstance(v, str) and v.startswith("COUPANG|") else None
        except Exception:
            return None

    @staticmethod
    def _write_cache(value: str) -> None:
        try:
            os.makedirs(os.path.dirname(FridaSignClient.CACHE), exist_ok=True)
            with open(FridaSignClient.CACHE, "w", encoding="utf-8") as f:
                json.dump({"coupang_app": value}, f)
        except Exception:
            pass

    def _poke_ui(self) -> None:
        """Make the app issue an API request so we can see its headers.

        The descriptor is only visible once the app signs something, so nudge it: a
        launch intent (onNewIntent refresh), a couple of swipes (feed paging) and a
        bottom-tab round trip. All of these are UI-only, no data is sent anywhere.
        """
        _adb(self.serial, "am", "start", "-n", LAUNCHER)
        for action in (("input", "swipe", "540", "900", "540", "1900", "250"),
                       ("input", "tap", "320", "2161"),      # category tab
                       ("input", "tap", "104", "2161"),      # home tab
                       ("input", "swipe", "540", "900", "540", "1900", "250")):
            _adb(self.serial, *action)
            time.sleep(0.8)

    def descriptor(self, poke: bool = True, wait_s: float = 8.0) -> Optional[str]:
        """Live `coupang-app` header value (cached in `crawler/.cache/`).

        Read from the app's own requests (`Request$Builder.addHeader`), so it always
        matches the device's FCM token / UUIDs / PCID. Cached because the value is
        stable for an install; delete the cache file if the app is reinstalled.
        """
        cached = self._read_cache()
        if cached:
            return cached
        self.connect()
        got = self.captured()
        if got.get("app"):
            self._write_cache(got["app"])
            return got["app"]
        deadline = time.time() + wait_s
        pokes = 0
        while time.time() < deadline:
            got = self.captured()
            if got.get("app"):
                self._write_cache(got["app"])
                return got["app"]
            if poke and pokes < 3:
                pokes += 1
                self._poke_ui()
            else:
                time.sleep(0.5)
        return None

    def fetch(self, url: str, headers: dict) -> dict:
        return self._rpc("fetch", url, json.dumps(headers))


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Frida attach bridge to com.coupang.mobile")
    ap.add_argument("path", nargs="?", help="path+query to sign")
    ap.add_argument("--captured", action="store_true", help="print live descriptor/x-cp-s")
    ap.add_argument("--serial", default=None)
    a = ap.parse_args()

    c = FridaSignClient(serial=a.serial)
    try:
        if a.captured:
            print(json.dumps(c.captured(), indent=1, ensure_ascii=False))
        if a.path:
            print(json.dumps(c.sign(a.path), indent=1)[:400])
        if not a.captured and not a.path:
            print("pid", c.start_app(), "descriptor?", bool(c.descriptor()))
    finally:
        c.close()
