#!/usr/bin/env python3
"""
Stage 0 — prove (or disprove) that the device-free OfflineS1 signer generalizes
to the personalized-home canonical `/modular/v1/pages/32/home/main`.

It drives the on-emulator app ONCE for the home/main path via hook_both (which
returns the native enc INPUTS A_in/B_in and the 96-byte M buffer, plus the real
x-cp-s token), then checks, layer by layer, against those ground-truth values:

  1. enc_input_B(partial)                 == device B_in        (input B derivation)
  2. OfflineS1.enc_B(B_in)                == device M[38:70]    (Unicorn enc, B)
  3. OfflineS1.enc_A(A_in)                == device M[0:32]     (Unicorn enc, A) <-- the
                                                                  divergence risk
  4. seam(encA,encB)                      == device M[32:38]
  5. SHA256(assemble_M(encA,encB))        == token s1           (end-to-end)

Any mismatch at (3) is exactly the "enc_A does not generalize to a long canonical"
symptom flagged in memory; the script reports which layer breaks.

Run (emulator-5554 + frida-server + app installed):
    python3 crawler/verify_s1_homemain.py
Env:
    CP_HOOK   path to hook_both.compiled.js (frida-compiled)
    CP_SO     path to libcdssdk.so (else OfflineS1 default)
    CP_PATH   signing path (default: the home/main personalized feed)
    CP_SERIAL adb serial (default emulator-5554)
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "frida_signer", "enc_oracle"))

from xcps import decode_token                                   # noqa: E402
from enc_input import enc_input_A, enc_input_B                  # noqa: E402
from s1_assemble import assemble_M, build_seam                  # noqa: E402
from s1_signer import OfflineS1                                 # noqa: E402

SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")
PKG = "com.coupang.mobile"
HOOK = os.environ.get(
    "CP_HOOK", os.path.join(HERE, "frida_signer", "hook_both.compiled.js"))
PATH = os.environ.get("CP_PATH", "/modular/v1/pages/32/home/main?apiCall=true")


def _capture(path: str, warmup_s: int = 14) -> dict:
    """Launch the app, attach, and sign `path` once; return the native I/O.

    We attach to a running app (not spawn) because Coupang's cold start is slow
    enough to trip frida's spawn-launch timeout; signing is driven by RPC, so no
    spawn-time gating is needed.
    """
    import frida
    import subprocess
    dev = frida.get_device(SERIAL)
    subprocess.run(["adb", "-s", SERIAL, "shell", "am", "force-stop", PKG],
                   capture_output=True)
    time.sleep(1)
    subprocess.run(["adb", "-s", SERIAL, "shell", "am", "start", "-n",
                    f"{PKG}/.activity.SplashActivity"], capture_output=True)

    def _pid():
        out = subprocess.run(["adb", "-s", SERIAL, "shell", "pidof", PKG],
                             capture_output=True, text=True).stdout.strip()
        return int(out.split()[0]) if out.split() else None

    pid = None
    for _ in range(20):
        time.sleep(1)
        pid = _pid()
        if pid:
            break
    if not pid:
        raise RuntimeError("app did not start (pidof empty)")
    time.sleep(warmup_s)  # let the signature SDK + native lib initialize
    if _pid() != pid:
        raise RuntimeError(f"app exited during warmup (anti-debug?); last pid {pid}")
    session = dev.attach(pid)
    with open(HOOK, encoding="utf-8") as f:
        script = session.create_script(f.read())
    script.on("message", lambda m, d: None)
    script.load()
    time.sleep(2)
    try:
        last = {}
        for attempt in range(4):
            r = script.exports_sync.sign(path)
            if r.get("xcps") and r.get("A_in") and r.get("M"):
                return r
            last = r
            time.sleep(2)
        return last
    finally:
        try:
            session.detach()
        except Exception:
            pass


def _ok(label: str, cond: bool) -> bool:
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    return cond


def main() -> int:
    print(f"Stage 0 — OfflineS1 generalization check on:\n  {PATH}\n")
    print(f"driving app on {SERIAL} via {os.path.basename(HOOK)} ...")
    cap = _capture(PATH)
    if not (cap.get("xcps") and cap.get("A_in") and cap.get("M")):
        print("CAPTURE FAILED:", cap)
        return 2

    xcps = cap["xcps"]
    A_in = bytes.fromhex(cap["A_in"])
    B_in = bytes.fromhex(cap["B_in"]) if cap.get("B_in") else None
    M = bytes.fromhex(cap["M"])[:70]
    dev_encA, dev_seam, dev_encB = M[0:32], M[32:38], M[38:70]

    tok = decode_token(xcps)
    c3 = tok["c3"]
    tok_s1 = base64.b64decode(tok["s1"])
    partial = "&".join(f"c{i}={tok['c%d' % i]}" for i in range(1, 9))

    print(f"\ncaptured: c3={c3}  token s1={tok_s1.hex()}")
    print(f"          device M[0:32] (encA)={dev_encA.hex()}")
    print(f"          device M[38:70](encB)={dev_encB.hex()}")
    print(f"          device A_in={A_in.hex()}")
    print(f"          sanity: SHA256(M)==token s1 ? "
          f"{hashlib.sha256(M).digest()==tok_s1}\n")

    all_ok = True

    # (1) input B derivation from the partial token string
    if B_in is not None:
        all_ok &= _ok("enc_input_B(partial) == device B_in",
                      enc_input_B(partial) == B_in)
    # input A derivation: canonical not captured here; report both variants vs A_in
    for v in ("reversed", "forward"):
        try:
            got = enc_input_A(PATH, c3, variant=v)
            print(f"   (note) enc_input_A(PATH,c3,{v}) == A_in ? {got == A_in} "
                  f"(PATH-only; real canonical is 14-seg, so a mismatch here is expected)")
        except Exception as e:
            print(f"   (note) enc_input_A {v}: {e}")

    print("\nbuilding device-free enc oracles (Unicorn) ...")
    signer = OfflineS1(os.environ.get("CP_SO") or None)

    # (2) Unicorn enc_B on the real B_in
    off_encB = signer.enc_B(B_in) if B_in is not None else None
    if off_encB is not None:
        all_ok &= _ok("OfflineS1.enc_B(B_in) == device encB", off_encB == dev_encB)
    else:
        all_ok = _ok("OfflineS1.enc_B(B_in) finalized", False) and all_ok

    # (3) Unicorn enc_A on the real home/main A_in  <-- the generalization crux
    off_encA = signer.enc_A(A_in)
    if off_encA is None:
        all_ok = _ok("OfflineS1.enc_A(A_in) finalized (None = emulation stalled "
                     "== the memory-flagged divergence)", False) and all_ok
    else:
        all_ok &= _ok("OfflineS1.enc_A(A_in) == device encA", off_encA == dev_encA)

    # (4)+(5) seam and end-to-end s1, only if both enc outputs are present
    if off_encA is not None and off_encB is not None:
        all_ok &= _ok("seam(encA,encB) == device seam",
                      build_seam(off_encA, off_encB, PATH) == dev_seam)
        s1 = hashlib.sha256(assemble_M(off_encA, off_encB, PATH)).digest()
        all_ok &= _ok("SHA256(assemble_M) == token s1  [END-TO-END]", s1 == tok_s1)
        if s1 != tok_s1:
            print(f"      offline s1={s1.hex()}\n      token   s1={tok_s1.hex()}")

    print("\nRESULT:", "PASS — OfflineS1 generalizes to home/main (pure-offline sign OK)"
          if all_ok else
          "FAIL — see first failing layer above (Stage 1 needed)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
