#!/usr/bin/env python3
"""verify_s1_parity.py — does the OFFLINE signer match the DEVICE for arbitrary paths?

The offline signer was closed on `/modular/v1/pages/32/home/main`. Every other route
tested by `probe_endpoints.py` relies on the SAME s1 core being path-parameterised, so
this script asks the app's own native signer (`SignatureGeneratorImpl.signData`) for a
token on several paths, then recomputes `s1` purely offline and compares byte-exact.

Needs: emulator with the app + frida-server. No network.

Run:  python3 crawler/verify_s1_parity.py
"""
import base64
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
EO = os.path.join(HERE, "frida_signer", "enc_oracle")
sys.path.insert(0, HERE)
sys.path.insert(0, EO)

SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")
PKG = "com.coupang.mobile"
AGENT = os.path.join(HERE, "frida_signer", "cap_s.compiled.js")

PATHS = [
    "/modular/v1/pages/32/home/main?apiCall=false",
    "/modular/v1/pages/11/products/brand-shop?brandName=%EB%82%98%EC%9D%B4%ED%82%A4",
    "/v3/categories/all",
    "/v3/intro",
    "/v3/review/bestReview?productId=9165805224",
    "/modular/v1/endpoints/555/target-promotion-nudging?x=1",
]


def _sh(*a):
    return subprocess.run(["adb", "-s", SERIAL, "shell", *a],
                          capture_output=True, text=True).stdout


def token_fields(b64: str) -> dict:
    return dict(p.split("=", 1) for p in
                base64.b64decode(b64).decode("latin1").split("&") if "=" in p)


def main() -> int:
    import frida
    from s1_signer import OfflineS1

    dev = frida.get_device(SERIAL)
    _sh("am", "force-stop", PKG)
    time.sleep(1)
    _sh("am", "start", "-n", f"{PKG}/.activity.SplashActivity")
    pid = None
    for _ in range(25):
        time.sleep(1)
        out = _sh("pidof", PKG).split()
        if out:
            pid = int(out[0])
            break
    if not pid:
        print("app did not start")
        return 2
    time.sleep(15)

    session = dev.attach(pid)
    with open(AGENT, encoding="utf-8") as f:
        sc = session.create_script(f.read())
    sc.on("message", lambda m, d: None)
    sc.load()
    time.sleep(2)

    signer = OfflineS1(os.environ.get("CP_SO") or None)
    ok = 0
    rows = []
    try:
        for path in PATHS:
            r = {}
            for _ in range(3):
                try:
                    r = sc.exports_sync.sign(path)
                except Exception as e:
                    r = {"err": str(e)}
                if r.get("code") == 0 and r.get("xcps"):
                    break
                time.sleep(2)
            if not r.get("xcps"):
                print(f"  DEVICE-ERR {path[:60]} {str(r.get('err'))[:60]}")
                rows.append({"path": path, "device": "err"})
                continue
            f = token_fields(r["xcps"])
            dev_s1 = base64.b64decode(f["s1"])
            cap = r.get("cap") or {}
            partial = cap.get("partial") or ""
            c3 = int(f["c3"])
            mine = signer.s1(path, c3, partial)
            same = mine == dev_s1
            ok += same
            rows.append({"path": path, "c3": c3, "match": same,
                         "device_s1": dev_s1.hex(), "offline_s1": mine.hex(),
                         "partial_len": len(partial)})
            print(f"  {'PASS' if same else 'FAIL'}  {path[:70]}")
            if not same:
                print(f"        device={dev_s1.hex()}\n        offline={mine.hex()}")
    finally:
        try:
            session.detach()
        except Exception:
            pass

    print(f"\nRESULT: offline s1 == device s1 on {ok}/{len(PATHS)} paths")
    out = os.path.join(HERE, "..", "data", "s1_parity_paths.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=2)
    print(f"wrote {out}")
    return 0 if ok == len(PATHS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
