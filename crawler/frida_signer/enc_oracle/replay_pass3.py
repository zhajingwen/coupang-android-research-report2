#!/usr/bin/env python3
"""Replay pass3 offline: seed a device snapshot into enc_emu's base-0 image and run
0x160414 -> 0x162be0, logging every executed PC + buffer write. Deflattens pass3."""
import sys, os, json, struct
sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
import enc_emu
from unicorn import *
from unicorn.arm64_const import *
import capstone

SO=sys.argv[1]; SNAP=sys.argv[2]
PASS3=0x160414; PASS4=0x162be0
c=json.load(open(SNAP)); s3=c['snap3']; s4=c.get('snap4') or {}
dev_base=int(s3['base'],16)

emu=enc_emu.EncEmu(SO); uc=emu.uc
md=capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

def mapat(addr,size):
    a=addr & ~0xFFF; e=(addr+size+0xFFF)&~0xFFF
    for pg in range(a,e,0x1000):
        try: uc.mem_map(pg, 0x1000, UC_PROT_ALL)
        except UcError: pass

# 1) map + write stack window
stk_lo=int(s3['stack_lo'],16)
stk=bytes.fromhex(s3['stack'])
mapat(stk_lo, len(stk)+0x40); uc.mem_write(stk_lo, stk)
# extend stack mapping generously around sp
sp=int(s3['sp'],16); mapat(sp-0x4000, 0x8000)
uc.mem_write(stk_lo, stk)  # rewrite after wider map

# 2) write buffer (BUF_LO) and wide buffer
buflo=int(s3['buflo'],16); mapat(buflo-0x40,0x200)
if s3.get('bufwide'): uc.mem_write(buflo-0x20, bytes.fromhex(s3['bufwide']))
uc.mem_write(buflo, bytes.fromhex(s3['buf']))

# 3) pointer targets captured
for k,v in s3['ptrs'].items():
    try:
        a=int(v['addr'],16); b=bytes.fromhex(v['bytes'])
        if a>0x1000: mapat(a-0x20, len(b)+0x80); uc.mem_write(a,b)
    except Exception as e: pass

# 4) jump table copy at device addr, filled with EMU base-0 slots from 0x362850 region
jt_dev=int(s3['regs']['x21'],16)   # device jump table base
# read EMU relocated slots from low image
JT_EMU=0x362850; NSLOT=0x400  # 1024 slots copy, generous
emu_slots=uc.mem_read(JT_EMU, NSLOT*8)
mapat(jt_dev-0x40, NSLOT*8+0x80)
uc.mem_write(jt_dev, bytes(emu_slots))

# 5) seed registers verbatim (device values; stack/buf/jt now mapped at device addrs)
REG={}
for i in range(0,29): REG[i]=int(s3['regs']['x%d'%i],16)
for r in range(0,29):
    uc.reg_write(getattr(sys.modules['unicorn.arm64_const'],'UC_ARM64_REG_X%d'%r), REG[r])
uc.reg_write(UC_ARM64_REG_FP, int(s3['regs']['fp'],16))
uc.reg_write(UC_ARM64_REG_LR, int(s3['regs']['lr'],16))
uc.reg_write(UC_ARM64_REG_SP, sp)

# trace hooks
pcs=[]; faults=[]; STEP=[0]; GATH=[]; E4=[]; F0=[]; IDXBASE=[0]; BUILD=[]
def rd(name): return uc.reg_read(getattr(sys.modules['unicorn.arm64_const'],'UC_ARM64_REG_'+name))
def hcode(uc,addr,size,u):
    pcs.append(addr)
    if addr==0x1604c4:
        import struct as _s
        sp=rd('SP')
        s_cc=_s.unpack('<i',uc.mem_read(sp+0xcc,4))[0]
        k=_s.unpack('<i',uc.mem_read(sp+0x108,4))[0]
        v=rd('X10')&0xffffffff
        BUILD.append((v,k,s_cc))
    if addr in (0x15f6a0,0x15fe6c):
        import struct as _s
        sp=rd('SP')
        v=_s.unpack('<i',uc.mem_read(sp+0xfc,4))[0]
        s60=_s.unpack('<i',uc.mem_read(sp+0x60,4))[0]
        s68=_s.unpack('<i',uc.mem_read(sp+0x68,4))[0]
        bv=uc.mem_read(buflo+v,1)[0] if 0<=v<32 else -1
        bp=uc.mem_read(buflo+v-1,1)[0] if 1<=v<32 else -1
        SITE.append(('s1' if addr==0x15f6a0 else 's2', v, rd('X9' if addr==0x15f6a0 else 'X8')&0xffffffff, s60, s68, bv, bp))
    if addr==0x1603e4:
        E4.append((rd('X9'), rd('X8')&0xffffffff))
        if not IDXBASE[0]: IDXBASE[0]=rd('X9')
    if addr==0x1603f0:
        F0.append((rd('X0'), rd('X8')&0xffffffffffffffff))
    if addr==0x160400:
        x0=rd('X0'); x8=rd('X8'); x10=rd('X10'); w8=uc.reg_read(UC_ARM64_REG_W8) if False else (rd('X8')&0xff)
        try: src=struct.unpack('<i',uc.mem_read(rd('SP')+0xfc,4))[0]
        except Exception: src=None
        GATH.append((x10&0xffffffff, x8, rd('X8')&0xff, src, rd('X0'), rd('X9')))
    if STEP[0]<0:
        code=uc.mem_read(addr,size)
        try:
            i=next(md.disasm(bytes(code),addr)); dis="%s %s"%(i.mnemonic,i.op_str)
        except StopIteration: dis="?"
        regs=" ".join("x%d=%x"%(n,uc.reg_read(getattr(sys.modules['unicorn.arm64_const'],'UC_ARM64_REG_X%d'%n))) for n in (8,9,10,11))
        print("  %06x  %-30s | %s"%(addr,dis,regs))
    STEP[0]+=1
BUFW=[]; IDXW=[]; KW=[]; SITE=[]
SPBASE=int(s3['sp'],16)
IDXREG=int(s3['ptrs']['sp_a8']['addr'],16)
def hwrite(uc,access,addr,size,value,u):
    if buflo-0 <= addr < buflo+32:
        st=bytes(uc.mem_read(buflo,32))
        pc=uc.reg_read(UC_ARM64_REG_PC)
        BUFW.append((pc,st.hex()))
    for off,nm in ((0x108,'k'),(0x74,'b74'),(0xcc,'s_cc'),(0xfc,'v')):
        if addr==SPBASE+off:
            pc=uc.reg_read(UC_ARM64_REG_PC)
            KW.append((nm, pc, value & 0xffffffff))
    if IDXREG <= addr < IDXREG+0x40:
        pc=uc.reg_read(UC_ARM64_REG_PC)
        IDXW.append((pc, (addr-IDXREG)//4, value & 0xffffffff))
def hfault(uc,access,addr,size,value,u):
    faults.append((uc.reg_read(UC_ARM64_REG_PC),addr,access))
    a=addr&~0xFFF
    try: uc.mem_map(a,0x1000,UC_PROT_ALL); uc.mem_write(a,b'\x00'*0x1000)
    except UcError: pass
    return True
uc.hook_add(UC_HOOK_CODE, hcode)
uc.hook_add(UC_HOOK_MEM_UNMAPPED, hfault)
uc.hook_add(UC_HOOK_MEM_WRITE, hwrite)

print("pass3 buf(in):",s3['buf'])
if s4.get('buf'): print("pass4 buf(expected pass3 out):",s4['buf'])
try:
    uc.emu_start(PASS3, PASS4, count=2000000)
    stopped="reached PASS4"
except UcError as e:
    stopped="UcError %s @pc=%#x"%(e, uc.reg_read(UC_ARM64_REG_PC))
out=bytes(uc.mem_read(buflo,32))
print("stopped:",stopped)
print("executed insns:",len(pcs)," distinct PCs:",len(set(pcs)))
print("buf(out):",out.hex())
if s4.get('buf'):
    print("MATCH pass4.buf:", out.hex()==s4['buf'])
print("faults(first 8):",[(hex(p),hex(a),ac) for p,a,ac in faults[:8]], "total",len(faults))
# save pc sequence
exp=s4.get('buf')
print("buf writes:",len(BUFW))
# distinct states in order
seen=[]; prev=None
for pc,st in BUFW:
    if st!=prev: seen.append((pc,st)); prev=st
print("distinct buf states:",len(seen))
for pc,st in seen[:40]: print("   %06x %s%s"%(pc,st," <== EXPECTED pass3 out" if st==exp else ""))
hit=any(st==exp for _,st in seen)
print("expected pass3-out reached during run:",hit)
json.dump({"seen":[[hex(p),st] for p,st in seen]}, open(os.path.join(os.path.dirname(SNAP),"pass3_bufwrites.json"),"w"))
if GATH:
    x0=GATH[0][4]; x9=GATH[0][5]
    try:
        import struct as _st
        idxarr=list(_st.unpack('<64i', uc.mem_read(x9,64*4)))
        print("idxarr[0:40]:",idxarr[:40])
    except Exception as e: print("idxarr err",e)
    try:
        src=bytes(uc.mem_read(x0,160)); print("srcbuf(x0)[0:160]:",src.hex())
    except Exception as e: print("src err",e)
# dump idxarr from captured base, and srcbuf from x0
import struct as _st
if IDXBASE[0]:
    try:
        arr=list(_st.unpack('<64i', uc.mem_read(IDXBASE[0],64*4)))
        print("IDXARR base=%#x [0:40]:"%IDXBASE[0], arr[:40])
    except Exception as e: print("idxarr read err",e)
if F0:
    x0=F0[0][0]
    try: print("SRCBUF(x0=%#x)[0:64]:"%x0, bytes(uc.mem_read(x0,64)).hex())
    except Exception as e: print("srcbuf err",e)
print("\n== E4 (idxarr_base, src_idx) first 34 ==")
for e in E4[:34]: print("   base=%#x src_idx=%d"%(e[0],e[1]))
print("\n== F0 (srcbuf_base, offset=idxarr[src]) first 34 ==")
for f in F0[:34]: print("   srcbuf=%#x off=%d"%(f[0],f[1]))
# PAIR: each gather write corresponds to one F0 (offset) and the current src_idx from E4
# F0[i] offset, GATH[i] (dst,_,val,srcctr). Build full table.
print("\n== PAIRED pass3 gather table ==")
print("idxarr(boundaries):", arr[:12])
print("dst src_ctr  off  val")
tbl=[]
for i in range(len(GATH)):
    dst=GATH[i][0]; srcctr=GATH[i][3]; val=GATH[i][2]
    off=F0[i][1] if i<len(F0) else None
    tbl.append((dst,srcctr,off,val))
    print("  %2d   %2s    %3s  %02x"%(dst,srcctr,off,val))
json.dump({"idxarr":arr[:16],"in":s3['buf'],"table":tbl}, open(os.path.join(os.path.dirname(SNAP),"pass3_pairtable.json"),"w"))
print("\n== SITE decisions (which, v, b74new, s60, s68, buf[v], buf[v-1]) ==", len(SITE))
for t in SITE: print("   %s v=%2s new=%3d s60=%3d s68=%3d bv=%02x bprev=%02x"%(t[0],t[1],t[2] if t[2]<0x80000000 else t[2]-2**32,t[3],t[4],t[5]&0xff,t[6]&0xff))
print("\n== writes to k/s_cc/v slots (name, pc, value) ==", len(KW))
from collections import Counter as _C
pcset=_C((nm,hex(pc)) for nm,pc,_ in KW)
for key,c in pcset.most_common(): print("   ",key,"x",c)
print("  -- first 50 k-slot writes --")
for nm,pc,val in [w for w in KW if w[0]=='k'][:50]:
    print("    k <- %d  @pc=%06x"%(val if val<0x80000000 else val-0x100000000, pc))
print("\n== BUILD (v, bucket k, state s@cc) ==", len(BUILD))
for b in BUILD: print("   v=%2d k=%d s=%d (s+0x4b)%%32=%d"%(b[0],b[1],b[2],(b[2]+0x4b)%32))
print("\n== idxarr-region writes (pc, word_index, value) ==", len(IDXW))
for w in IDXW[:60]: print("   pc=%06x idx[%d] = %d (%#x)"%(w[0],w[1],w[2] if w[2]<0x80000000 else w[2]-0x100000000, w[2]))
print("\n== gather writes (dst, bufidx_used, val, src_ctr) ==", len(GATH))
for g in GATH[:40]: print("   dst=%2d idxarr[src]=%3d val=%02x src=%s"%(g[0],g[1],g[2],g[3]))
json.dump(GATH, open(os.path.join(os.path.dirname(SNAP),"pass3_gather.json"),"w"))
