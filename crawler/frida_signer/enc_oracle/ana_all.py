#!/usr/bin/env python3
"""Across all captured full-traces: compare pass1 output to final to measure passes 2-4 effect."""
import json, os, sys
sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
import enc_prefix

FP = "/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj"

def s8(b): return b - 256 if b >= 128 else b

def pm_swap(D):
    p = bytearray(D); p[30], p[31] = D[31], D[30]; return bytes(p)

def pairwise_max(pm):
    o = bytearray(32)
    for i in range(31):
        o[i] = pm[i] if s8(pm[i]) >= s8(pm[i+1]) else pm[i+1]
    o[31] = pm[31]
    return bytes(o)

def final_of(seq):
    last = None
    for s in seq:
        _, st = s.split("|")
        last = bytes.fromhex(st)
    return last

def gather():
    items = []  # (label, input, final)
    wst = json.load(open(os.path.join(FP, "wst.json")))
    for k, v in wst.items():
        items.append((k, bytes.fromhex(v["in"]), final_of(v["wst"])))
    try:
        wm = json.load(open(os.path.join(FP, "wst_multi.json")))
        for i, e in enumerate(wm):
            # structure: {'wst':[...], 'input_real':?}  find input
            inp = e.get("input_real") or e.get("in")
            if inp:
                items.append((f"multi{i}", bytes.fromhex(inp), final_of(e["wst"])))
    except Exception as ex:
        print("wst_multi skip:", ex)
    try:
        du = json.load(open(os.path.join(FP, "dual.json")))
        items.append(("dual", bytes.fromhex(du["input_real"]), final_of(du["wst"])))
    except Exception as ex:
        print("dual skip:", ex)
    return items

def main():
    for label, inp, final in gather():
        D = enc_prefix.enc_prefix(inp)
        p1 = pairwise_max(pm_swap(D))
        diff = [i for i in range(32) if p1[i] != final[i]]
        print(f"[{label:7s}] D={D.hex()}")
        print(f"          p1 ={p1.hex()}")
        print(f"          fin={final.hex()}")
        print(f"          pass2-4 changed {len(diff)} pos: {diff}")
        if diff:
            print("          detail:", [(i, hex(p1[i]), '->', hex(final[i])) for i in diff])
        print()

if __name__ == "__main__":
    main()
