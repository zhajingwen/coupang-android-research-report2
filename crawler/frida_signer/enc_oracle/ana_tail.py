#!/usr/bin/env python3
"""Reconstruct enc tail pass-boundary states from device full write-traces (wst.json)."""
import json, sys, os
sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
import enc_prefix

FP = "/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj"

def load_trace(entry):
    """entry: {'in':hex,'wst':[ 'pc|state', ...]} -> (input, [(pc,state_bytes)])"""
    inp = bytes.fromhex(entry["in"])
    seq = []
    for s in entry["wst"]:
        pc_s, st = s.split("|")
        seq.append((int(pc_s, 16), bytes.fromhex(st)))
    return inp, seq

def distinct_states(seq):
    out = []
    prev = None
    for pc, st in seq:
        if st != prev:
            out.append((pc, st))
            prev = st
    return out

def main():
    wst = json.load(open(os.path.join(FP, "wst.json")))
    label = sys.argv[1] if len(sys.argv) > 1 else "a5"
    inp, seq = load_trace(wst[label])
    D = enc_prefix.enc_prefix(inp)
    ds = distinct_states(seq)
    print(f"input[{label}] = {inp.hex()}")
    print(f"enc_prefix(D)  = {D.hex()}")
    print(f"total writes={len(seq)} distinct_states={len(ds)}")
    print(f"final (enc out)= {ds[-1][1].hex()}")
    # locate D in distinct states
    idx = next((i for i,(pc,st) in enumerate(ds) if st == D), None)
    print(f"D found at distinct-state index {idx} (pc=0x{ds[idx][0]:x})" if idx is not None else "D NOT FOUND in trace")
    start = idx if idx is not None else 0
    print(f"\n--- TAIL distinct states from D (idx {start}) ---")
    for i in range(start, len(ds)):
        pc, st = ds[i]
        nd = len(set(st))
        print(f"[{i-start:3d}] pc=0x{pc:06x} nd={nd:2d} {st.hex()}")

if __name__ == "__main__":
    main()
