#!/usr/bin/env python3
"""Extract per-pass boundary states (D,p1,p2in,p2,p3,p4in,final) from firing_caps traces."""
import json, sys, os
sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
import enc_prefix
HERE = os.path.dirname(os.path.abspath(__file__))

def distinct(wst):
    ds = []; prev = None
    for s in wst:
        pc, st = s.split("|"); st = bytes.fromhex(st); pc = int(pc, 16)
        if st != prev: ds.append((pc, st)); prev = st
    return ds

def segment_runs(wst):
    """split the write-trace into separate enc invocations at each 0x15e988 (round0 init)."""
    runs = []; cur = []
    for s in wst:
        pc = int(s.split("|")[0], 16)
        if pc == 0x15e988 and cur:
            runs.append(cur); cur = []
        cur.append(s)
    if cur: runs.append(cur)
    return runs

def extract(cap):
    inp = bytes.fromhex(cap["in"])
    D = enc_prefix.enc_prefix(inp)
    # pick the enc run whose prefix output equals D(injected A)
    runs = segment_runs(cap["wst"])
    chosen = None
    for run in runs:
        dsr = distinct(run)
        if any(st == D for _, st in dsr):
            chosen = run; break
    if chosen is None:
        chosen = runs[0]
    ds = distinct(chosen)
    pcs = [p for p, _ in ds]
    # pass1 end = last 0x1618f8
    idx_p1 = max((i for i, (p, _) in enumerate(ds) if p == 0x1618f8), default=None)
    # pass2 = 0x162450 transition with biggest distinct drop after idx_p1
    best = None
    for i in range(1, len(ds)):
        if ds[i][0] == 0x162450 and (idx_p1 is None or i > idx_p1):
            drop = len(set(ds[i-1][1])) - len(set(ds[i][1]))
            if best is None or drop > best[0]:
                best = (drop, i)
    idx_p2 = best[1] if best else None
    # pass3 end = last 0x160414
    idx_p3 = max((i for i, (p, _) in enumerate(ds) if p == 0x160414), default=None)
    # pass4 = 0x162be0
    idx_p4 = max((i for i, (p, _) in enumerate(ds) if p == 0x162be0), default=None)
    def st(i): return ds[i][1] if i is not None else None
    return {
        "in": inp, "D": D,
        "p1": st(idx_p1),
        "p2in": st(idx_p2 - 1) if idx_p2 else None,
        "p2": st(idx_p2),
        "p3": st(idx_p3),
        "p4in": st(idx_p4 - 1) if idx_p4 else None,
        "final": ds[-1][1],
        "drop2": best[0] if best else 0,
    }

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "firing_caps.json")
    caps = json.load(open(path))
    firing = 0
    rows = []
    for cap in caps:
        r = extract(cap)
        p1, final = r["p1"], r["final"]
        changed = sum(1 for i in range(32) if p1[i] != final[i]) if p1 else 0
        fire = changed >= 10
        if fire: firing += 1
        rows.append((r, changed, fire))
    print(f"total={len(caps)} fully_firing(>=10 pos changed p1->final)={firing}")
    # show a few firing examples' pass chain
    shown = 0
    for r, changed, fire in rows:
        if fire and shown < 4:
            print(f"\n[firing] in={r['in'].hex()}  changed={changed} drop2={r['drop2']}")
            for k in ["D", "p1", "p2in", "p2", "p3", "p4in", "final"]:
                v = r[k]
                nd = len(set(v)) if v else "-"
                print(f"   {k:5s} nd={nd} {v.hex() if v else None}")
            shown += 1
    # persist extracted rows for the solver
    out = [{k: (v.hex() if isinstance(v, (bytes, bytearray)) else v) for k, v in r.items()}
           for r, _, f in rows if f]
    json.dump(out, open(os.path.join(HERE, "passes.json"), "w"))
    print(f"\n[+] wrote {len(out)} firing rows -> passes.json")

if __name__ == "__main__":
    main()
