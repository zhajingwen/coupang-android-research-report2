#!/usr/bin/env python3
"""
Stage 1 verify — pure-offline s1 for home/main using the REAL partial string.

Stage 0 established: enc_A oracle generalizes (OfflineS1.enc_A(A_in)==device encA),
and enc_input_A(path, c3, 'reversed')==device A_in. The only open piece was the B
chain; hook_both's M/B_in were captured dirty on this path.

Here we hook DeviceSecuritySdk.s(headers, partial, ts, bool, ver) to grab the app's
OWN partial string (arg1) and the resulting token, then build s1 fully offline from
public data only:
    encA = OfflineS1.enc_A(enc_input_A(path, c3, 'reversed'))
    encB = OfflineS1.enc_B(enc_input_B(real_partial))
    s1   = SHA256(assemble_M(encA, encB))
and compare to the token's real s1. PASS => pure-offline sign works for home/main.
"""
from __future__ import annotations
import base64, hashlib, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "frida_signer", "enc_oracle"))
from xcps import decode_token                                   # noqa: E402
from enc_input import enc_input_A, enc_input_B                  # noqa: E402
from s1_assemble import assemble_M, build_seam                  # noqa: E402
from s1_signer import OfflineS1                                 # noqa: E402

SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")
PKG = "com.coupang.mobile"
HOOK = os.environ.get("CP_HOOK",
    os.path.join(HERE, "frida_signer", "cap_s.compiled.js"))
PATH = os.environ.get("CP_PATH", "/modular/v1/pages/32/home/main?apiCall=true")


def _sh(*a):
    return subprocess.run(["adb", "-s", SERIAL, "shell", *a],
                          capture_output=True, text=True).stdout


def capture(path, warmup_s=14):
    import frida
    dev = frida.get_device(SERIAL)
    _sh("am", "force-stop", PKG); time.sleep(1)
    _sh("am", "start", "-n", f"{PKG}/.activity.SplashActivity")
    pid = None
    for _ in range(20):
        time.sleep(1)
        out = _sh("pidof", PKG).split()
        if out:
            pid = int(out[0]); break
    if not pid:
        raise RuntimeError("app did not start")
    time.sleep(warmup_s)
    session = dev.attach(pid)
    with open(HOOK) as f:
        sc = session.create_script(f.read())
    sc.on("message", lambda m, d: None)
    sc.load(); time.sleep(2)
    try:
        for _ in range(4):
            r = sc.exports_sync.sign(path)
            if r.get("xcps") and r.get("cap"):
                return r
            time.sleep(2)
        return r
    finally:
        try: session.detach()
        except Exception: pass


def main():
    print(f"Stage 1 verify — pure-offline s1 for:\n  {PATH}\n")
    r = capture(PATH)
    cap = r.get("cap")
    if not (r.get("xcps") and cap):
        print("CAPTURE FAILED:", r); return 2
    real_partial = cap["partial"]
    real_canonical = cap["headers"]
    tok = decode_token(r["xcps"])
    c3 = tok["c3"]
    tok_s1 = base64.b64decode(tok["s1"])
    rebuilt_partial = "&".join(f"c{i}={tok['c%d' % i]}" for i in range(1, 9))

    print(f"c3={c3}  token s1={tok_s1.hex()}")
    print(f"real canonical (arg0) [{len(real_canonical)}B]: {real_canonical[:90]}...")
    print(f"real partial   (arg1) [{len(real_partial)}B]: {real_partial[:90]}...")
    print(f"rebuilt partial from token c1..c8 == real partial ? "
          f"{rebuilt_partial == real_partial}")
    if rebuilt_partial != real_partial:
        print(f"  rebuilt[{len(rebuilt_partial)}B]: {rebuilt_partial[:90]}...")

    signer = OfflineS1(os.environ.get("CP_SO") or None)

    # A chain: path-only reversed (Stage-0 proven)
    a_in = enc_input_A(PATH, c3, variant="reversed")
    encA = signer.enc_A(a_in)
    # B chain: from the app's REAL partial
    b_in = enc_input_B(real_partial)
    encB = signer.enc_B(b_in)

    print(f"\nencA offline = {encA.hex() if encA else None}")
    print(f"encB offline = {encB.hex() if encB else None}")
    if encA and encB:
        s1 = hashlib.sha256(assemble_M(encA, encB, PATH)).digest()
        ok = s1 == tok_s1
        print(f"\noffline s1 = {s1.hex()}")
        print(f"token   s1 = {tok_s1.hex()}")
        print("RESULT:", "PASS — pure-offline s1 reproduces home/main token"
              if ok else "FAIL")
        if not ok:
            # extra diagnostics: try rebuilt partial, and canonical-as-A
            b2 = signer.enc_B(enc_input_B(rebuilt_partial))
            if b2:
                s1b = hashlib.sha256(assemble_M(encA, b2, PATH)).digest()
                print(f"  [alt] s1 with rebuilt-partial B = {s1b.hex()}  match={s1b==tok_s1}")
            encA_c = signer.enc_A(enc_input_A(real_canonical, c3, variant="reversed"))
            if encA_c:
                s1c = hashlib.sha256(assemble_M(encA_c, encB, PATH)).digest()
                print(f"  [alt] s1 with canonical-as-A    = {s1c.hex()}  match={s1c==tok_s1}")
        return 0 if ok else 1
    print("RESULT: FAIL — enc oracle returned None"); return 1


if __name__ == "__main__":
    sys.exit(main())
