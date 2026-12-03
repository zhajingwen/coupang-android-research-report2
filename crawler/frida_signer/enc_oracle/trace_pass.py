#!/usr/bin/env python3
"""Single-step a tail pass function in Unicorn, logging disasm+regs to find the bad branch."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_emu
from unicorn import *
from unicorn.arm64_const import *
import capstone

SO = sys.argv[1]
ENTRY = int(sys.argv[2], 0)
emu = enc_emu.EncEmu(SO)
uc = emu.uc
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

# set up a 32-byte buffer (use a plausible pass input)
inbuf = emu._heap_alloc(64, zero=True)
testD = bytes.fromhex("5e54545454545455555555555e6f6f6f6f6f6f6f6f6f6f6f246f6f6f58580808")
uc.mem_write(inbuf, testD)

log = []
def hook(uc, address, size, user):
    code = uc.mem_read(address, size)
    try:
        i = next(md.disasm(bytes(code), address))
        dis = f"{i.mnemonic} {i.op_str}"
    except StopIteration:
        dis = "?"
    # read regs referenced crudely: dump x8..x17 occasionally
    # snapshot a few regs each step
    r = {n: uc.reg_read(getattr(__import__('unicorn.arm64_const', fromlist=['x']), f"UC_ARM64_REG_X{n}")) for n in range(0,18)}
    log.append((address, dis, r))

h = uc.hook_add(UC_HOOK_CODE, hook)
emu.fault=None
sp = enc_emu.STACK_BASE + enc_emu.STACK_SIZE - 0x1000
uc.reg_write(UC_ARM64_REG_SP, sp)
uc.reg_write(UC_ARM64_REG_X0, inbuf)
uc.reg_write(UC_ARM64_REG_X1, 32)
uc.reg_write(UC_ARM64_REG_LR, enc_emu.MAGIC_RET)
try:
    uc.emu_start(ENTRY, enc_emu.MAGIC_RET, count=200)
except UcError as e:
    print("STOP:", e)
if emu.fault:
    print("FAULT:", [hex(x) if isinstance(x,int) else x for x in emu.fault])
print(f"executed {len(log)} insns (last 45):")
for addr, dis, r in log[-45:]:
    hot = " ".join(f"x{n}={r[n]:x}" for n in (8,9,10,11,16,17) if r[n] not in (0,))
    print(f"  0x{addr:06x}  {dis:28s} | {hot}")
