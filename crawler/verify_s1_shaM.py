#!/usr/bin/env python3
"""
Stage 2 — capture the REAL M for home/main at the SHA-256 core input and locate,
layer by layer, where the pure-offline rebuild diverges.

Unlike verify_s1_v2 (which reads M dirty off the stack at CALLOFF), this hooks the
SHA-256 core itself (libcdssdk.so @ vaddr 0x165e78, sig sha256(x0=msg, x1=len,
x2=out)). Per signing there are 3 SHA-256 calls; the **len==70** call's input is
the authoritative M (encA=M[0:32], seam=M[32:38], encB=M[38:70]) and its output is
s1 (SHA256(M)==s1). With ground-truth M in hand we compare:

    M[0:32]  vs OfflineS1.enc_A(enc_input_A(path, c3, 'reversed'))     (A layer)
    M[38:70] vs OfflineS1.enc_B(enc_input_B(real_partial))             (B layer)
    M[32:38] vs build_seam(M[0:32], M[38:70])                          (seam layer)
    SHA256(M) vs token s1                                              (hash sanity)

so any remaining home/main gap is pinned to exactly one layer instead of guessed.

Run (emulator-5554 + frida-server + app 9.5.1):
    python3 crawler/verify_s1_shaM.py
Env: CP_HOOK (cap_shaM.compiled.js), CP_SO, CP_PATH, CP_SERIAL.
"""
from __future__ import annotations
import base64, hashlib, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "frida_signer", "enc_oracle"))
from xcps import decode_token                                   # noqa: E402
from enc_input import enc_input_A, enc_input_B                  # noqa: E402
from s1_assemble import assemble_M, build_seam                  # noqa: E402
from s1_signer import OfflineS1                                 # noqa: E402

SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")
PKG = "com.coupang.mobile"
HOOK = os.environ.get("CP_HOOK", os.path.join(
    HERE, "frida_signer", "cap_shaM.compiled.js"))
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
        last = {}
        for _ in range(4):
            r = sc.exports_sync.cap(path)
            if r.get("xcps") and any(s.get("len") == 70 for s in r.get("sha", [])):
                return r
            last = r
            time.sleep(2)
        return last
    finally:
        try: session.detach()
        except Exception: pass


def _ok(label, cond):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    return bool(cond)


def main():
    print(f"Stage 2 — real-M capture @ SHA-256 core for:\n  {PATH}\n")
    r = capture(PATH)
    shas = r.get("sha", [])
    m_entry = next((s for s in shas if s.get("len") == 70), None)
    if not (r.get("xcps") and m_entry):
        print("CAPTURE FAILED. sha lens:", [s.get("len") for s in shas])
        print(json.dumps(r, indent=1)[:600]); return 2

    M = bytes.fromhex(m_entry["inp"])[:70]
    dev_encA, dev_seam, dev_encB = M[0:32], M[32:38], M[38:70]
    tok = decode_token(r["xcps"])
    c3 = tok["c3"]
    tok_s1 = base64.b64decode(tok["s1"])
    rebuilt_partial = "&".join(f"c{i}={tok['c%d' % i]}" for i in range(1, 9))
    real_partial = (r.get("cap_s") or {}).get("partial") or rebuilt_partial

    print(f"captured {len(shas)} SHA calls, lens={[s['len'] for s in shas]}")
    print(f"c3={c3}  token s1={tok_s1.hex()}")
    print(f"real M [70B] = {M.hex()}")
    print(f"  encA M[0:32]  = {dev_encA.hex()}")
    print(f"  seam M[32:38] = {dev_seam.hex()}")
    print(f"  encB M[38:70] = {dev_encB.hex()}")
    print(f"  SHA256(M)==s1 ? {hashlib.sha256(M).digest()==tok_s1}")
    print(f"  rebuilt_partial==real_partial ? {rebuilt_partial==real_partial}\n")

    all_ok = _ok("SHA256(real M) == token s1 (M is authoritative)",
                 hashlib.sha256(M).digest() == tok_s1)

    signer = OfflineS1(os.environ.get("CP_SO") or None)

    # enc-input hash direction is gated by c3 parity (EVEN->forward, ODD->reversed),
    # the SAME selector for A and B (see enc_input.variant_for_c3).
    from enc_input import variant_for_c3                        # noqa: E402
    v = variant_for_c3(c3)
    print(f"\n  c3 parity -> enc-input variant = {v}")

    # ---- A layer ----
    a_in = enc_input_A(PATH, c3, variant=v)
    off_encA = signer.enc_A(a_in)
    print(f"  offline encA = {off_encA.hex() if off_encA else None}")
    all_ok &= _ok("OfflineS1.enc_A == device encA (M[0:32])", off_encA == dev_encA)

    # ---- B layer ---- try real partial and rebuilt partial
    for tag, part in (("real_partial", real_partial), ("rebuilt_partial", rebuilt_partial)):
        b_in = enc_input_B(part, variant=v)
        off_encB = signer.enc_B(b_in)
        match = off_encB == dev_encB
        print(f"  offline encB [{tag}] = {off_encB.hex() if off_encB else None}  match={match}")
        if match:
            all_ok &= _ok(f"OfflineS1.enc_B == device encB (M[38:70]) via {tag}", True)
            break
    else:
        all_ok = _ok("OfflineS1.enc_B == device encB (M[38:70])", False) and all_ok

    # ---- seam layer (independent of oracle: uses device enc bytes) ----
    all_ok &= _ok("build_seam(devEncA,devEncB) == device seam (M[32:38])",
                  build_seam(dev_encA, dev_encB, PATH) == dev_seam)
    print(f"      seam rebuilt = {build_seam(dev_encA, dev_encB, PATH).hex()}  device = {dev_seam.hex()}")

    # ---- end to end ----
    if off_encA:
        bb = signer.enc_B(enc_input_B(real_partial))
        if bb:
            s1 = hashlib.sha256(assemble_M(off_encA, bb, PATH)).digest()
            all_ok &= _ok("SHA256(assemble_M(offEncA,offEncB)) == token s1 [END-TO-END]",
                          s1 == tok_s1)

    # persist the ground-truth vector for regression (hashes only; no device IDs)
    out = {"path": PATH, "c3": c3, "partial": real_partial,
           "M": M.hex(), "s1": tok_s1.hex(),
           "encA": dev_encA.hex(), "seam": dev_seam.hex(), "encB": dev_encB.hex()}
    vp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "home_main_M_vector.json")
    with open(vp, "w") as f:
        json.dump(out, f, indent=1)
    print(f"\nwrote ground-truth M vector -> {os.path.normpath(vp)}")

    print("\nRESULT:", "PASS — pure-offline s1 closed for home/main"
          if all_ok else "FAIL — see first failing layer above")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
