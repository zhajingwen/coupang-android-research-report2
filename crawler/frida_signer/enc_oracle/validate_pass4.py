#!/usr/bin/env python3
"""Sweep the len arg to 0x162bdc (pass4 reduce); check if output == captured final."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_emu
from unicorn import UcError
from unicorn.arm64_const import *

SO = sys.argv[1]
ENTRY = 0x162bdc
rows = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "passes.json")))
emu = enc_emu.EncEmu(SO)
uc = emu.uc
print(f"reloc RELATIVE={emu.reloc_count} ABS64/GLOB={emu.abs64}")

def run_once(p4in, length):
    emu.fault = None
    emu.heap_ptr = enc_emu.HEAP_BASE
    buf = emu._heap_alloc(256, zero=True)
    uc.mem_write(buf, p4in)
    sp = enc_emu.STACK_BASE + enc_emu.STACK_SIZE - 0x2000
    for r in range(0, 29):
        uc.reg_write(getattr(__import__('unicorn.arm64_const', fromlist=['x']), f"UC_ARM64_REG_X{r}"), 0)
    uc.reg_write(UC_ARM64_REG_SP, sp)
    uc.reg_write(UC_ARM64_REG_X0, buf)
    uc.reg_write(UC_ARM64_REG_X1, length)
    uc.reg_write(UC_ARM64_REG_LR, enc_emu.MAGIC_RET)
    try:
        uc.emu_start(ENTRY, enc_emu.MAGIC_RET, count=2000000)
        ok = True
    except UcError as e:
        ok = False
    out = bytes(uc.mem_read(buf, 32))
    return ok and emu.fault is None, out

sample = rows[0]
p4in = bytes.fromhex(sample["p4in"])
final = bytes.fromhex(sample["final"])
print("p4in :", p4in.hex())
print("final:", final.hex())
print("sweeping len 1..40:")
for L in range(1, 41):
    ok, out = run_once(p4in, L)
    tag = ""
    if ok:
        if out == final: tag = "  <<< EXACT MATCH"
        elif out != p4in: tag = "  (ran, changed)"
        else: tag = "  (ran, identity)"
    else:
        tag = f"  fault@{hex(emu.fault[0]) if emu.fault else '?'}"
    if ok or L <= 5:
        print(f"  len={L:2d} ok={ok} out={out.hex()}{tag}")
