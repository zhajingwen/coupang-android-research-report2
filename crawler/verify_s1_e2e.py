#!/usr/bin/env python3
"""verify_s1_e2e.py — end-to-end, DEVICE-FREE s1 closure for home/main.

For every vector in fixtures/home_main_M_vectors.json this rebuilds the full
x-cp-s `s1` with NO device in the loop:

    encA = enc_oracle_A( enc_input_A(path, c3, variant) )
    encB = enc_oracle_B( enc_input_B_from_digest(partial_sha[variant]) )
    M    = assemble_M(encA, encB, path)          #  enc(A) ‖ seam ‖ enc(B)
    s1   = SHA256(M)

and checks encA, encB, M and s1 byte-exact against the captured fixture. The
`enc` transform itself runs in the pure-Unicorn oracle (enc_full.EncOracle); the
input derivation, seam and final hash are all pure Python.

This is the regression that proves home/main s1 is fully offline (16/16). The
long-standing enc_B "~21% off-by-1-byte" was an oracle EXTRACTION bug (the buffer
was snapshotted inside a UC_HOOK_MEM_WRITE handler, which fires before the store
commits, dropping finalize's last store byte); it is fixed by reading the buffer
at CALLOFF. See docs/HOME-MAIN-BREAKTHROUGH.md §8 (修复 4).

The native lib path is external to this repo; override with $CDSSDK_SO. If it is
not found the script SKIPs (exit 0) rather than failing, so it is safe in CI that
lacks the binary — the oracle-free pieces are covered by s1_cascade.py and
test_seam_parity.py.

Run:  python3 crawler/verify_s1_e2e.py
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EO = os.path.join(HERE, "frida_signer", "enc_oracle")
sys.path.insert(0, HERE)
sys.path.insert(0, EO)

DEFAULT_SO = os.path.join(HERE, "lib", "libcdssdk.so")
SO = os.environ.get("CDSSDK_SO", DEFAULT_SO)
FIXTURE = os.path.join(HERE, "..", "fixtures", "home_main_M_vectors.json")


def main() -> int:
    if not os.path.exists(SO):
        print(f"[skip] libcdssdk.so not found at {SO} (set $CDSSDK_SO). "
              "Oracle-free pieces are covered by s1_cascade.py / test_seam_parity.py.")
        return 0

    import enc_full
    from enc_input import enc_input_A, _encB_from_digest, variant_for_c3
    from s1_assemble import assemble_M

    oa = enc_full.EncOracle(SO, os.path.join(EO, "snapenc.json"), variant="A")
    ob = enc_full.EncOracle(SO, os.path.join(EO, "snapenc_B.json"), variant="B")
    vecs = json.load(open(FIXTURE, encoding="utf-8"))

    ea_ok = eb_ok = m_ok = s1_ok = 0
    for i, v in enumerate(vecs):
        path, c3 = v["path"], v["c3"]
        var = variant_for_c3(c3)
        inA = enc_input_A(path, c3, variant=var)
        dig = bytes.fromhex(v["partial_sha_rev"] if var == "reversed" else v["partial_sha_fwd"])
        inB = _encB_from_digest(dig)
        encA, encB = oa.enc(inA), ob.enc(inB)
        M = assemble_M(encA, encB, path)
        ea = encA == bytes.fromhex(v["encA"])
        eb = encB == bytes.fromhex(v["encB"])
        mm = M == bytes.fromhex(v["M"])
        ss = hashlib.sha256(M).digest() == bytes.fromhex(v["s1"])
        ea_ok += ea; eb_ok += eb; m_ok += mm; s1_ok += ss
        if not (ea and eb and mm and ss):
            print(f"  v{i:2d} FAIL  encA={ea} encB={eb} M={mm} s1={ss}  (var={var})")

    n = len(vecs)
    print(f"home/main device-free s1 end-to-end:")
    print(f"  enc(A)        : {ea_ok}/{n}")
    print(f"  enc(B)        : {eb_ok}/{n}")
    print(f"  assemble_M    : {m_ok}/{n}")
    print(f"  SHA256(M)==s1 : {s1_ok}/{n}")
    ok = s1_ok == n and m_ok == n and ea_ok == n and eb_ok == n and n > 0
    print("\nRESULT:", "PASS — home/main s1 is fully offline (no device)" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
