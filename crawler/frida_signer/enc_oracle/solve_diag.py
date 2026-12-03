#!/usr/bin/env python3
"""Structural diagnostics for passes 2,3,4 over many firing samples."""
import json, os
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__))
rows = json.load(open(os.path.join(HERE, "passes.json")))
def b(h): return bytes.fromhex(h) if h else None

def s8(x): return x-256 if x>=128 else x

def diag(name, ins, outs):
    n=len(ins)
    multiset_eq=sum(1 for a,o in zip(ins,outs) if Counter(a)==Counter(o))
    subset=sum(1 for a,o in zip(ins,outs) if set(o)<=set(a))
    sorted_asc=sum(1 for a,o in zip(ins,outs) if list(o)==sorted(a))
    sorted_desc=sum(1 for a,o in zip(ins,outs) if list(o)==sorted(a,reverse=True))
    sorted_asc_s=sum(1 for a,o in zip(ins,outs) if list(o)==sorted(a,key=s8))
    sorted_desc_s=sum(1 for a,o in zip(ins,outs) if list(o)==sorted(a,key=s8,reverse=True))
    # locality: out[i] in {in[i-1],in[i],in[i+1]}
    loc=0
    for a,o in zip(ins,outs):
        if all(o[i] in (a[max(0,i-1)],a[i],a[min(31,i+1)]) for i in range(32)): loc+=1
    # 06 introduced?
    intro06=sum(1 for a,o in zip(ins,outs) if (6 in o) and (6 not in a))
    print(f"== {name} (n={n}) ==")
    print(f"  multiset preserved : {multiset_eq}/{n}")
    print(f"  out values ⊆ in     : {subset}/{n}")
    print(f"  == sorted asc(u8)   : {sorted_asc}/{n}")
    print(f"  == sorted desc(u8)  : {sorted_desc}/{n}")
    print(f"  == sorted asc(s8)   : {sorted_asc_s}/{n}")
    print(f"  == sorted desc(s8)  : {sorted_desc_s}/{n}")
    print(f"  local(i-1,i,i+1)    : {loc}/{n}")
    print(f"  introduces 0x06     : {intro06}/{n}")

P1=[b(r["p1"]) for r in rows]
P2IN=[b(r["p2in"]) for r in rows]
P2=[b(r["p2"]) for r in rows]
P3=[b(r["p3"]) for r in rows]
P4IN=[b(r["p4in"]) for r in rows]
FIN=[b(r["final"]) for r in rows]

diag("pass2 (p2in -> p2)", P2IN, P2)
diag("pass3 (p2 -> p3)", P2, P3)
diag("pass4 (p4in -> final)", P4IN, FIN)
