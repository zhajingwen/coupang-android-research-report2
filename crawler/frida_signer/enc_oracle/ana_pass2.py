#!/usr/bin/env python3
"""Test whether pass2 (the big 0x162450 gather) is an input-independent permutation."""
import json, sys
sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
import enc_prefix
FP = "/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj"

def distinct(seq):
    ds=[];prev=None
    for pc,st in seq:
        if st!=prev: ds.append((pc,st));prev=st
    return ds

def load(e):
    inp=bytes.fromhex(e.get("input_real") or e["in"])
    seq=[(int(s.split("|")[0],16),bytes.fromhex(s.split("|")[1])) for s in e["wst"]]
    return inp,distinct(seq)

def biggest_162450_drop(ds):
    """find the 0x162450 transition i-1->i with the largest #distinct drop (pass2)."""
    best=None
    for i in range(1,len(ds)):
        pc,st=ds[i]
        if pc==0x162450:
            drop=len(set(ds[i-1][1]))-len(set(st))
            if best is None or drop>best[0]:
                best=(drop,ds[i-1][1],st)
    return best

def perm_constraints(a,b):
    """candidate source positions: for each out pos i, set of in pos j with a[j]==b[i]."""
    return [frozenset(j for j in range(32) if a[j]==b[i]) for i in range(32)]

traces=[]
wm=json.load(open(FP+"/wst_multi.json"))
for i,e in enumerate(wm): traces.append((f"multi{i}",*load(e)))

cons=None
for label,inp,ds in traces:
    b=biggest_162450_drop(ds)
    if not b:
        print(label,"no 162450 drop");continue
    drop,pin,pout=b
    print(f"{label}: pass2 drop={drop}  in ={pin.hex()}")
    print(f"{'':7s}             out={pout.hex()}")
    c=perm_constraints(pin,pout)
    cons=c if cons is None else [cons[i]&c[i] for i in range(32)]

print("\n--- intersected source-position candidates per output index ---")
fixed=0;ambig=0;empty=0
sigma=[]
for i,s in enumerate(cons):
    s=sorted(s)
    sigma.append(s)
    tag="FIXED" if len(s)==1 else ("EMPTY!" if len(s)==0 else "amb")
    if len(s)==1: fixed+=1
    elif len(s)==0: empty+=1
    else: ambig+=1
    print(f"  out[{i:2d}] <- in{ s } {tag}")
print(f"\nfixed={fixed} ambiguous={ambig} empty={empty}")
if empty==0 and ambig<=8:
    print(">> pass2 is consistent with an input-independent gather permutation (mostly pinned).")
elif empty>0:
    print(">> NOT a pure gather permutation (some output value absent from input) -> value-generating pass.")
